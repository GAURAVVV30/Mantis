package network

import (
	"context"
	"fmt"
	"strings"
)

// BuildNFTRuleset constructs a strictly scoped per-instance nftables ruleset.
// It never flushes global host rules and enforces policy drop on input, forward, and output.
func BuildNFTRuleset(inst InstanceNetwork, endpoints []ServiceEndpoint, mgmtListenIP string) string {
	var b strings.Builder

	fmt.Fprintf(&b, "table inet %s {\n", inst.NFTTableName)

	// Input chain: allow loopback, established/related, and explicitly allowlisted simulation ports from GuestIP only.
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority 0; policy drop;\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	if mgmtListenIP != "" && mgmtListenIP != "0.0.0.0" {
		fmt.Fprintf(&b, "    ip daddr %s drop\n", mgmtListenIP)
	}
	b.WriteString("    ip daddr 127.0.0.0/8 drop\n")
	for _, ep := range endpoints {
		fmt.Fprintf(&b, "    iifname \"%s\" ip saddr %s ip daddr %s %s dport %d accept\n",
			inst.TapName, inst.GuestIP, inst.SimulationIP, ep.Proto, ep.Port)
	}
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n\n")

	// Forward chain: zero forwarding (blocks Internet egress, host access, and cross-case traffic).
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority 0; policy drop;\n")
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n\n")

	// Output chain: prevent INetSim or namespace processes from initiating external connections.
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy drop;\n")
	b.WriteString("    oif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    oifname \"%s\" ip saddr %s ip daddr %s accept\n",
		inst.TapName, inst.SimulationIP, inst.GuestIP)
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n")

	b.WriteString("}\n")
	return b.String()
}

func applyFirewallRules(
	ctx context.Context,
	runner CommandRunner,
	ipBin string,
	nftBin string,
	inst InstanceNetwork,
	endpoints []ServiceEndpoint,
	mgmtListenIP string,
) error {
	ruleset := BuildNFTRuleset(inst, endpoints, mgmtListenIP)
	if _, err := runner.Run(ctx, ipBin, ruleset, "netns", "exec", inst.NetnsName, nftBin, "-f", "-"); err != nil {
		return fmt.Errorf("apply nftables rules for %s: %w", inst.ExecutionID, err)
	}
	return nil
}

func removeFirewallRules(
	ctx context.Context,
	runner CommandRunner,
	ipBin string,
	nftBin string,
	inst InstanceNetwork,
) error {
	if inst.NetnsName == "" || inst.NFTTableName == "" {
		return nil
	}
	_, err := runner.Run(ctx, ipBin, "", "netns", "exec", inst.NetnsName, nftBin, "delete", "table", "inet", inst.NFTTableName)
	return err
}

func inspectFirewallTable(
	ctx context.Context,
	runner CommandRunner,
	ipBin string,
	nftBin string,
	inst InstanceNetwork,
) (string, error) {
	out, err := runner.Run(ctx, ipBin, "", "netns", "exec", inst.NetnsName, nftBin, "list", "table", "inet", inst.NFTTableName)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func verifyDefaultDropPolicy(nftOutput string, inst InstanceNetwork) error {
	if !strings.Contains(nftOutput, "table inet "+inst.NFTTableName) {
		return fmt.Errorf("expected nftables table %q not found", inst.NFTTableName)
	}
	if strings.Count(nftOutput, "policy drop") < 3 {
		return fmt.Errorf("expected default-deny 'policy drop' on input, forward, and output chains in %s", inst.NFTTableName)
	}
	return nil
}
