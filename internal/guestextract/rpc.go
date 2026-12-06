package guestextract

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

type rpcRequest struct {
	AuthToken string          `json:"auth_token"`
	Method    string          `json:"method"`
	JobID     string          `json:"job_id,omitempty"`
	Process   *ProcessRequest `json:"process,omitempty"`
}

type rpcResponse struct {
	OK       bool                `json:"ok"`
	Error    string              `json:"error,omitempty"`
	Status   *JobStatus          `json:"status,omitempty"`
	Manifest *ExtractionManifest `json:"manifest,omitempty"`
}

// RPCServer serves narrowly scoped Stage 18 operations over an authenticated Unix domain socket.
// It exposes ProcessArtifact, GetProcessingStatus, CancelProcessing, and RetrieveManifest only
// (never arbitrary file-read or shell-execution RPCs).
type RPCServer struct {
	svc       *Service
	authToken string
	ln        net.Listener
}

// StartRPCServer binds an authenticated UDS listener for guest extraction RPCs.
func StartRPCServer(socketPath, authToken string, svc *Service) (*RPCServer, error) {
	if strings.TrimSpace(authToken) == "" {
		return nil, errors.New("rpc auth_token must not be empty")
	}
	if len(socketPath) > 107 {
		return nil, errors.New("socket path exceeds 107 bytes")
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(socketPath, 0o600)
	s := &RPCServer{svc: svc, authToken: authToken, ln: ln}
	go s.serve()
	return s, nil
}

func (s *RPCServer) Close() error {
	return s.ln.Close()
}

func (s *RPCServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *RPCServer) handleConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(io.LimitReader(c, 64*1024))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: false, Error: "read request failed"})
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: false, Error: "invalid JSON request"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.AuthToken), []byte(s.authToken)) != 1 {
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: false, Error: ErrUnauthorizedRequest.Error()})
		return
	}

	ctx := context.Background()
	switch req.Method {
	case "ProcessArtifact":
		if req.Process == nil {
			_ = json.NewEncoder(c).Encode(rpcResponse{OK: false, Error: "missing process payload"})
			return
		}
		m, pErr := s.svc.ProcessArtifact(ctx, *req.Process)
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: pErr == nil, Error: errMsg(pErr), Manifest: m})
	case "GetProcessingStatus":
		st, gErr := s.svc.GetProcessingStatus(ctx, req.JobID)
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: gErr == nil, Error: errMsg(gErr), Status: st})
	case "CancelProcessing":
		cErr := s.svc.CancelProcessing(ctx, req.JobID)
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: cErr == nil, Error: errMsg(cErr)})
	case "RetrieveManifest":
		m, rErr := s.svc.RetrieveManifest(ctx, req.JobID)
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: rErr == nil, Error: errMsg(rErr), Manifest: m})
	default:
		_ = json.NewEncoder(c).Encode(rpcResponse{OK: false, Error: fmt.Sprintf("unsupported RPC method %q", req.Method)})
	}
}

// RPCClient invokes Stage 18 operations over an authenticated Unix socket.
type RPCClient struct {
	SocketPath string
	AuthToken  string
}

func (c *RPCClient) Call(ctx context.Context, req rpcRequest) (*rpcResponse, error) {
	req.AuthToken = c.AuthToken
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	var resp rpcResponse
	if err := json.NewDecoder(io.LimitReader(conn, 4<<20)).Decode(&resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}
