package engine

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"netbridge/internal/transport"
)

// wgPeerStats 是单个对端的运行数据。
type wgPeerStats struct {
	handshake time.Time
	tx, rx    uint64
}

// parseIpcGet 解析 wireguard-go IpcGet 输出（按 public_key 分段）。
func parseIpcGet(data string, err error) map[string]*wgPeerStats {
	out := map[string]*wgPeerStats{}
	if err != nil {
		return out
	}
	var cur *wgPeerStats
	var curKey string
	for _, line := range strings.Split(data, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			curKey = v
			if _, exists := out[curKey]; !exists {
				out[curKey] = &wgPeerStats{}
			}
			cur = out[curKey]
		case "last_handshake_time_sec":
			if cur != nil {
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
					cur.handshake = time.Unix(sec, 0)
				}
			}
		case "tx_bytes":
			if cur != nil {
				cur.tx, _ = strconv.ParseUint(v, 10, 64)
			}
		case "rx_bytes":
			if cur != nil {
				cur.rx, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	return out
}

// fpTransport 返回对端的 transport 指纹。
func (p *peerState) fpTransport() transport.FP {
	var fp transport.FP
	if b, err := hex.DecodeString(p.fp); err == nil {
		copy(fp[:], b)
	}
	return fp
}

// decodePub 解码 base64 公钥。
func decodePub(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil
	}
	return b
}

// --- 前缀集合辅助 ---

func prefixesEqual(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[netip.Prefix]bool{}
	for _, p := range a {
		set[p] = true
	}
	for _, p := range b {
		if !set[p] {
			return false
		}
	}
	return true
}

func containsPrefix(list []netip.Prefix, p netip.Prefix) bool {
	for _, x := range list {
		if x == p {
			return true
		}
	}
	return false
}

func prefixDifference(a, b []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{}
	for _, x := range a {
		if !containsPrefix(b, x) {
			out = append(out, x)
		}
	}
	return out
}
