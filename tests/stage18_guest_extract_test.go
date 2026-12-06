package mantis_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/guestextract"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intake"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

func TestStage17ToStage18GuestExtractAndProvenanceIntegration(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	cfg := config.Default()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.ExecutionDir = filepath.Join(root, "executions")
	cfg.Storage.IntakeDir = filepath.Join(root, "intake")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	seed := filepath.Join(root, "seed.bin")
	_ = os.WriteFile(seed, []byte("\x7fELF-s18-seed"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, seed)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	sStore, _ := sample.NewStore(cfg.Storage.SamplesDir, cfg.Storage.TempDir, cfg.Intake.MaxUploadBytes, false)
	intakeSvc, err := intake.NewService(cfg, log, sStore, ingSvc.Cases(), ingSvc.Evidence())
	if err != nil {
		t.Fatalf("intake.NewService: %v", err)
	}

	// Stage 17: Upload ZIP archive without host extraction
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("payload/harmless.txt")
	_, _ = w.Write([]byte("stage18-e2e-payload"))
	_ = zw.Close()

	art, err := intakeSvc.UploadArchive(ctx, intake.UploadRequest{
		CaseID: string(ingRes.Case.ID), Filename: "sample.zip", Analyst: "analyst", Reader: bytes.NewReader(zipBuf.Bytes()),
	})
	if err != nil {
		t.Fatalf("UploadArchive: %v", err)
	}

	execID := "exec-s18-e2e"
	jobDir := filepath.Join(cfg.Storage.ExecutionDir, "jobs", execID)
	_ = os.MkdirAll(jobDir, 0o750)
	jobRaw, _ := json.Marshal(execution.Job{ExecutionID: interfaces.ExecutionID(execID), CaseID: ingRes.Case.ID, State: execution.StateReady})
	_ = os.WriteFile(filepath.Join(jobDir, "job.json"), jobRaw, 0o600)

	// Guest workspace & transfer receiver
	guestWS := t.TempDir()
	sockDir, _ := os.MkdirTemp("/tmp", "mantis-s18-e2e-")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	xferSock := filepath.Join(sockDir, "xfer.sock")
	ln, err := net.Listen("unix", xferSock)
	if err != nil {
		t.Fatalf("listen xfer: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	guestInputPath := filepath.Join(guestWS, execID, "input", "sample.zip")
	_ = os.MkdirAll(filepath.Dir(guestInputPath), 0o750)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		hdrLine, _ := br.ReadBytes('\n')
		var hdr struct {
			SizeBytes int64 `json:"size_bytes"`
		}
		_ = json.Unmarshal(hdrLine, &hdr)
		f, _ := os.OpenFile(guestInputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o400)
		h := sha256.New()
		n, _ := io.Copy(io.MultiWriter(f, h), io.LimitReader(br, hdr.SizeBytes))
		_ = f.Close()
		_ = json.NewEncoder(conn).Encode(intake.TransferAck{
			Accepted:      true,
			BytesReceived: n,
			SHA256:        hex.EncodeToString(h.Sum(nil)),
			GuestRef:      "sample.zip",
		})
	}()

	tr, err := intakeSvc.InitiateTransfer(ctx, intake.TransferRequest{
		CaseID: string(ingRes.Case.ID), ArtifactID: art.ArtifactID, ExecutionID: execID,
		Transport: &intake.UDSGuestTransport{SocketPath: xferSock, AuthToken: "tok"},
	})
	if err != nil || tr.State != intake.StateTransferVerified {
		t.Fatalf("InitiateTransfer failed: %+v, err=%v", tr, err)
	}

	// Stage 18: Guest-side extraction service + manifest registration
	guestSvc, err := guestextract.NewService(guestWS, guestextract.ExtractionPolicy{
		AllowedFormats:         []string{"zip", "tar", "gzip"},
		MaxCompressedBytes:     10 << 20,
		MaxTotalExtractedBytes: 1 << 20,
		MaxEntryBytes:          512 << 10,
		MaxEntries:             64,
		MaxDirectoryDepth:      8,
		MaxNestedDepth:         2,
		MaxNestedArchives:      4,
		Timeout:                10 * time.Second,
	})
	if err != nil {
		t.Fatalf("guestextract.NewService: %v", err)
	}

	manifest, err := guestSvc.ProcessArtifact(ctx, guestextract.ProcessRequest{
		CaseID:         string(ingRes.Case.ID),
		JobID:          execID,
		ArtifactID:     art.ArtifactID,
		ArchivePath:    guestInputPath,
		ExpectedSHA256: art.SHA256,
		ExpectedSize:   art.SizeBytes,
	})
	if err != nil || manifest.State != guestextract.StateComplete || manifest.ExtractedCount != 1 {
		t.Fatalf("ProcessArtifact failed: %+v, err=%v", manifest, err)
	}

	evID, err := intakeSvc.RegisterExtractionManifest(ctx, manifest)
	if err != nil || evID == "" {
		t.Fatalf("RegisterExtractionManifest failed: %v", err)
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(evID)); err != nil {
		t.Fatalf("Verify derived manifest evidence failed: %v", err)
	}
}
