// Package discovery 实现同局域网内的节点自动发现：
// 周期性向各网卡的广播地址发送信标，接收方回调上层后由其决定是否直连。
package discovery

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"
)

// DefaultPort 是发现协议使用的 UDP 端口。
const DefaultPort = 47211

type Beacon struct {
	Magic, FP, Pub, Name string
	Port                 int
	Seq                  uint64
	Subnets              []string
	Overlay              bool `json:"overlay,omitempty"`
	MAC                  []byte
}

func (b *Beacon) Sign(token string) {
	b.MAC = nil
	data, _ := json.Marshal(b)
	mac := hmac.New(sha256.New, []byte("netbridge/discovery/"+token))
	mac.Write(data)
	b.MAC = mac.Sum(nil)
}
func (b Beacon) Verify(token string) bool {
	age := time.Since(time.Unix(0, int64(b.Seq)))
	if token == "" || b.Magic != "nb2" || b.Port <= 0 || b.Port > 65535 || age < -15*time.Second || age > 15*time.Second {
		return false
	}
	sig := b.MAC
	b.Sign(token)
	return hmac.Equal(sig, b.MAC)
}

// Receiver 处理收到的信标（from 为发送方 UDP 地址）。
type Receiver func(from *net.UDPAddr, b *Beacon)

// Beaconer 周期发送并监听信标。
type Beaconer struct {
	current  func() *Beacon
	onBeacon Receiver

	mu      sync.Mutex
	conn    *net.UDPConn
	stop    chan struct{}
	stopped sync.WaitGroup
}

// New 创建信标器。各取值函数在发送/校验时调用。
func New(current func() *Beacon, onBeacon Receiver) *Beaconer {
	return &Beaconer{current: current, onBeacon: onBeacon, stop: make(chan struct{})}
}

// Start 启动发送与监听循环。
func (b *Beaconer) Start() error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: DefaultPort})
	if err != nil {
		return fmt.Errorf("监听发现端口 %d 失败: %w", DefaultPort, err)
	}
	b.mu.Lock()
	b.conn = c
	b.mu.Unlock()

	b.stopped.Add(2)
	go b.listenLoop(c)
	go b.sendLoop(c)
	return nil
}

// Stop 停止信标器。
func (b *Beaconer) Stop() {
	close(b.stop)
	b.mu.Lock()
	if b.conn != nil {
		b.conn.Close()
		b.conn = nil
	}
	b.mu.Unlock()
	b.stopped.Wait()
}

func (b *Beaconer) sendLoop(c *net.UDPConn) {
	defer b.stopped.Done()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		if bc := b.current(); bc != nil {
			data, _ := json.Marshal(bc)
			for _, dst := range broadcastAddrs() {
				c.WriteToUDP(data, dst)
			}
		}
		select {
		case <-b.stop:
			return
		case <-t.C:
		}
	}
}

func (b *Beaconer) listenLoop(c *net.UDPConn) {
	defer b.stopped.Done()
	buf := make([]byte, 4096)
	for {
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var bc Beacon
		if json.Unmarshal(buf[:n], &bc) != nil || bc.Magic != "nb2" || bc.FP == "" {
			continue
		}
		if b.onBeacon != nil {
			b.onBeacon(src, &bc)
		}
	}
}

// broadcastAddrs 收集所有 IPv4 网卡的广播地址。
func broadcastAddrs() []*net.UDPAddr {
	out := []*net.UDPAddr{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			ones, bits := ipnet.Mask.Size()
			if ip4 == nil || !ip4.IsPrivate() || bits != 32 || ones < 8 || ones > 30 {
				continue
			}
			// 计算定向广播地址
			broadcast := make(net.IP, 4)
			for i := range 4 {
				broadcast[i] = ip4[i] | ^ipnet.Mask[i]
			}
			out = append(out, &net.UDPAddr{IP: broadcast, Port: DefaultPort})
		}
	}
	return out
}
