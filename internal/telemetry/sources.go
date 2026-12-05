package telemetry

import "strings"

// SourceCatalog returns descriptors for all Stage 7 telemetry sources with explicit
// trust assumptions, permissions, and known blind spots.
func SourceCatalog(enabledSources []string) []SourceDescriptor {
	enabled := make(map[string]bool, len(enabledSources))
	for _, s := range enabledSources {
		enabled[strings.ToLower(strings.TrimSpace(s))] = true
	}

	return []SourceDescriptor{
		{
			Name:                "host_runtime",
			Enabled:             enabled["host_runtime"],
			TrustLevel:          TrustHostObserved,
			ObservedLocation:    "host (Firecracker supervisor & instance inspection)",
			CollectionMechanism: "Periodic sandbox.Runtime.Inspect state and process exit observation",
			PermissionsRequired: "Same unprivileged user running MANTIS orchestrator",
			GuestTamperable:     false,
			BlindSpots:          "Observes VM lifecycle, PID, and exit status only; cannot see internal guest syscalls",
		},
		{
			Name:                "network_boundary",
			Enabled:             enabled["network_boundary"],
			TrustLevel:          TrustHostObserved,
			ObservedLocation:    "host/namespace boundary (INetSim & isolated netns)",
			CollectionMechanism: "Host-side boundary inspection and INetSim service log observation",
			PermissionsRequired: "Read access to instance network workspace",
			GuestTamperable:     false,
			BlindSpots:          "Guest controls request payloads (domain names, HTTP paths); encrypted payloads without guest CA trust appear as TLS handshake metadata only",
		},
		{
			Name:                "execution_lifecycle",
			Enabled:             enabled["execution_lifecycle"],
			TrustLevel:          TrustHostObserved,
			ObservedLocation:    "host (Stage 6 Execution Controller)",
			CollectionMechanism: "Direct structured lifecycle hooks from execution.Controller",
			PermissionsRequired: "None beyond orchestrator process",
			GuestTamperable:     false,
			BlindSpots:          "Captures orchestration milestones and timeouts, not in-guest behavioral details",
		},
		{
			Name:                "guest_vsock",
			Enabled:             enabled["guest_vsock"],
			TrustLevel:          TrustGuestUntrusted,
			ObservedLocation:    "guest -> host authenticated Unix domain socket / virtio-vsock proxy",
			CollectionMechanism: "Bounded, token-authenticated newline-delimited JSON telemetry stream",
			PermissionsRequired: "Guest agent inside microVM; restricted 0600 UDS on host",
			GuestTamperable:     true,
			BlindSpots:          "Malware with guest privileges can terminate, blind, or spoof the guest agent and guest timestamps; treated strictly as untrusted guest-reported observations",
		},
	}
}
