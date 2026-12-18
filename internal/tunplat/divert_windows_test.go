package tunplat

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestDivertABI(t *testing.T) {
	var a divertAddress
	if unsafe.Sizeof(a) != 80 || unsafe.Offsetof(a.Flags) != 8 || unsafe.Offsetof(a.IfIdx) != 16 || unsafe.Offsetof(a.SubIfIdx) != 20 {
		t.Fatal("WINDIVERT_ADDRESS layout")
	}
}

func TestDivertFiles(t *testing.T) {
	for name, digest := range map[string]string{"WinDivert.dll": divertDLLHash, "WinDivert64.sys": divertSYSHash} {
		path := filepath.Join("..", "..", "deploy", "windivert", name)
		f, err := verifiedFile(path, digest)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		other := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(other, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
		if f, err := verifiedFile(other, digest); err == nil {
			f.Close()
			t.Fatal("unexpected file accepted")
		}
	}
}

func TestRuntimePortReservation(t *testing.T) {
	if _, _, _, err := reservePorts(1); err == nil {
		t.Fatal("unexpected protocol accepted")
	}
	for _, proto := range []int{6, 17} {
		first, count, release, err := reservePorts(proto)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		t.Logf("proto %d reserved %d ports from %d", proto, count, first)
		checkBind := func() error {
			if proto == 6 {
				l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(first)})
				if err == nil {
					l.Close()
				}
				return err
			}
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(first)})
			if err == nil {
				c.Close()
			}
			return err
		}
		if err = checkBind(); !errors.Is(err, windows.WSAEACCES) && !errors.Is(err, windows.WSAEADDRINUSE) {
			t.Fatalf("protocol %d bind to reserved port: %v", proto, err)
		}
		release()
		release()
		if err = checkBind(); err != nil {
			t.Fatalf("port %d not released: %v", first, err)
		}
	}
}

func TestDriverRetry(t *testing.T) {
	for _, tt := range []struct {
		failure error
		tries   int
		recover bool
	}{
		{windows.ERROR_ACCESS_DENIED, 1, false},
		{windows.ERROR_NO_SYSTEM_RESOURCES, 3, false},
		{windows.ERROR_NO_SYSTEM_RESOURCES, 2, true},
	} {
		count := 0
		_, err := retryOpen(func() (*divertHandle, error) {
			count++
			if tt.recover && count == 2 {
				return &divertHandle{}, nil
			}
			return nil, tt.failure
		}, func(time.Duration) {})
		if count != tt.tries || (err == nil) != tt.recover {
			t.Fatalf("got %d calls and %v for %+v", count, err, tt)
		}
	}
}
