package main

import (
	"encoding/json"
	"fmt"
	"io"
)

// Decode only numeric aggregate fields from the private control socket.
// No destination, endpoint, account or client identifiers are exported.
func writeMetrics(w io.Writer, data []byte) error {
	var s struct {
		ControlEOF    uint64 `json:"udp_control_eof"`
		IdleEOF       uint64 `json:"udp_idle_eof"`
		Refused       uint64 `json:"udp_refused"`
		Malformed     uint64 `json:"udp_malformed"`
		PostReply     uint64 `json:"udp_post_reply"`
		UDPBindErr    uint64 `json:"udp_bind_errors"`
		UDPOpenErr    uint64 `json:"udp_open_errors"`
		UDPReceiveErr uint64 `json:"udp_receive_errors"`
		UDPClientErr  uint64 `json:"udp_client_errors"`
		UDPRefreshErr uint64 `json:"udp_refresh_errors"`
		UDPSendErr    uint64 `json:"udp_send_errors"`
		Active        uint64 `json:"aliases_active"`
		Allocated     uint64 `json:"aliases_allocated"`
		Rebound       uint64 `json:"aliases_rebound"`
		Full          uint64 `json:"aliases_full"`
		Withdrawn     uint64 `json:"aliases_withdrawn"`
		Counts        *counts
		Exits         int    `json:"exit_count"`
		Timeout       uint64 `json:"timeout_ms"`
		Entries       uint64
		UDPReceived   uint64 `json:"udp_rx"`
		UDPSent       uint64 `json:"udp_tx"`
		UDPErrors     uint64 `json:"udp_errors"`
		UDPDrops      uint64 `json:"udp_drops"`
		UDPUnanswered uint64 `json:"udp_unanswered"`
		SaveError     bool   `json:"save_error"`
	}
	if json.Unmarshal(data, &s) != nil || s.Counts == nil || s.Exits < 1 || s.Exits > 6 || s.Timeout == 0 {
		return fmt.Errorf("invalid controller status")
	}
	var failed uint64
	if s.SaveError {
		failed = 1
	}
	for _, m := range []struct {
		name  string
		value uint64
	}{
		{"aliases_active", s.Active}, {"aliases_allocated_total", s.Allocated}, {"aliases_rebound_total", s.Rebound}, {"aliases_full_total", s.Full}, {"aliases_withdrawn_total", s.Withdrawn},
		{"exits_configured", uint64(s.Exits)}, {"timeout_milliseconds", s.Timeout}, {"history_entries", s.Entries}, {"history_save_error", failed},
		{"direct_total", s.Counts.Direct}, {"backup_total", s.Counts.Backup}, {"failed_total", s.Counts.Failed}, {"promoted_total", s.Counts.Promoted}, {"rejected_total", s.Counts.PromotionRejected},
		{"dns_rechecks_total", s.Counts.DNSRechecks}, {"dns_recovered_total", s.Counts.DNSRecovered}, {"dns_mismatch_total", s.Counts.DirectDNSMismatch},
		{"body_idle_total", s.Counts.BodyIdle}, {"body_reset_total", s.Counts.BodyReset}, {"body_verified_total", s.Counts.BodyVerified}, {"body_unconfirmed_total", s.Counts.BodyUnconfirmed},
		{"udp_refused_total", s.Refused}, {"udp_malformed_total", s.Malformed}, {"udp_post_reply_total", s.PostReply},
		{"udp_control_eof_total", s.ControlEOF}, {"udp_idle_eof_total", s.IdleEOF},
		{"udp_bind_errors_total", s.UDPBindErr}, {"udp_open_errors_total", s.UDPOpenErr}, {"udp_receive_errors_total", s.UDPReceiveErr}, {"udp_client_errors_total", s.UDPClientErr}, {"udp_refresh_errors_total", s.UDPRefreshErr}, {"udp_send_errors_total", s.UDPSendErr},
		{"udp_received_total", s.UDPReceived}, {"udp_sent_total", s.UDPSent}, {"udp_errors_total", s.UDPErrors}, {"udp_drops_total", s.UDPDrops}, {"udp_unanswered_total", s.UDPUnanswered},
	} {
		if _, err := fmt.Fprintf(w, "lotsman_%s %d\n", m.name, m.value); err != nil {
			return err
		}
	}
	return nil
}
