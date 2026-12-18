package tunplat

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinDivert 2.2.2-A x64，来源及许可见 deploy/windivert/ORIGIN.md。
const (
	divertDLLHash = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
	divertSYSHash = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
)

// 对应 WINDIVERT_ADDRESS 的 NETWORK 成员，整个联合体占 64 字节。
type divertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved  uint32
	IfIdx     uint32
	SubIfIdx  uint32
	_         [56]byte
}

type divertHandle struct {
	handle                     windows.Handle
	dll                        *windows.DLL
	read, write, stop, dispose *windows.Proc
}

// 校验后保持只读共享句柄，直到 WinDivertOpen 完成，以免加载期间被替换。
func verifiedFile(path, expected string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	sum := sha256.New()
	if _, err = io.Copy(sum, f); err != nil {
		f.Close()
		return nil, err
	}
	if hex.EncodeToString(sum.Sum(nil)) != expected {
		f.Close()
		return nil, fmt.Errorf("%s 校验失败，请重新解压完整的 Windows 客户端", filepath.Base(path))
	}
	return f, nil
}

func openDivert(filter string, flags uint64) (*divertHandle, error) {
	return retryOpen(func() (*divertHandle, error) { return openDivertOnce(filter, flags) }, time.Sleep)
}

// 首次启动驱动可能短暂失败。仅对可恢复的系统错误做有界重试，
// 签名、权限、文件校验和过滤规则错误立即返回。
func retryOpen(open func() (*divertHandle, error), pause func(time.Duration)) (*divertHandle, error) {
	for attempt := 0; ; attempt++ {
		h, err := open()
		if attempt >= 2 || !(errors.Is(err, windows.ERROR_NO_SYSTEM_RESOURCES) || errors.Is(err, windows.ERROR_SERVICE_DATABASE_LOCKED) || errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE)) {
			return h, err
		}
		pause(time.Duration(attempt+1) * 350 * time.Millisecond)
	}
}

func openDivertOnce(filter string, flags uint64) (*divertHandle, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(filepath.Dir(exe), "windivert")
	query, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	dll, err := verifiedFile(filepath.Join(dir, "WinDivert.dll"), divertDLLHash)
	if err != nil {
		return nil, err
	}
	defer dll.Close()
	driver, err := verifiedFile(filepath.Join(dir, "WinDivert64.sys"), divertSYSHash)
	if err != nil {
		return nil, err
	}
	defer driver.Close()
	module, err := windows.LoadLibraryEx(dll.Name(), 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("加载 WinDivert.dll 失败: %w", err)
	}
	h := &divertHandle{dll: &windows.DLL{Name: dll.Name(), Handle: module}}
	var open *windows.Proc
	for name, p := range map[string]**windows.Proc{
		"WinDivertOpen": &open, "WinDivertRecv": &h.read, "WinDivertSend": &h.write,
		"WinDivertShutdown": &h.stop, "WinDivertClose": &h.dispose,
	} {
		if *p, err = h.dll.FindProc(name); err != nil {
			h.dll.Release()
			return nil, err
		}
	}
	// WINDIVERT_LAYER_NETWORK，优先级 0。调用方只匹配本次保留的返回流量。
	r, _, err := open.Call(uintptr(unsafe.Pointer(query)), 0, 0, uintptr(flags))
	if windows.Handle(r) == windows.InvalidHandle || r == 0 {
		h.dll.Release()
		return nil, fmt.Errorf("WinDivertOpen: %w", err)
	}
	h.handle = windows.Handle(r)
	return h, nil
}

func (h *divertHandle) recv(p []byte, addr *divertAddress) (int, error) {
	if len(p) == 0 || addr == nil {
		return 0, windows.ERROR_INVALID_PARAMETER
	}
	var n uint32
	r, _, err := h.read.Call(uintptr(h.handle), uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if r == 0 {
		return 0, err
	}
	if int(n) > len(p) {
		return 0, io.ErrShortBuffer
	}
	return int(n), nil
}

func (h *divertHandle) send(p []byte, addr *divertAddress) error {
	if len(p) == 0 || addr == nil {
		return windows.ERROR_INVALID_PARAMETER
	}
	var n uint32
	r, _, err := h.write.Call(uintptr(h.handle), uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if r == 0 {
		return err
	}
	if int(n) != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

func (h *divertHandle) shutdown() error {
	const shutdownRecv = 1
	r, _, err := h.stop.Call(uintptr(h.handle), shutdownRecv)
	if r == 0 {
		// IOCTL 异常时也要解除已经在内核中等待的 Recv。
		return errors.Join(err, windows.CancelIoEx(h.handle, nil))
	}
	return nil
}

// 调用方先 shutdown，待所有接收与发送退出后再关闭并卸载。
func (h *divertHandle) close() error {
	if h.dll == nil {
		return nil
	}
	r, _, err := h.dispose.Call(uintptr(h.handle))
	if r != 0 {
		err = nil
	}
	err = errors.Join(err, h.dll.Release())
	h.dll = nil
	return err
}

// SIO_ACQUIRE_PORT_RESERVATION 由系统从动态端口池分配，关闭套接字即释放。
// 无需改动管理员维护的永久端口保留或动态端口范围。
func reservePorts(proto int) (first uint16, count uint16, release func(), err error) {
	const acquire = 0x98000064
	var kind int32
	switch proto {
	case windows.IPPROTO_TCP:
		kind = windows.SOCK_STREAM
	case windows.IPPROTO_UDP:
		kind = windows.SOCK_DGRAM
	default:
		return 0, 0, nil, windows.WSAEPROTONOSUPPORT
	}
	var data windows.WSAData
	if err = windows.WSAStartup(0x202, &data); err != nil {
		return 0, 0, nil, err
	}
	s, err := windows.WSASocket(windows.AF_INET, kind, int32(proto), nil, 0, windows.WSA_FLAG_NO_HANDLE_INHERIT)
	if err != nil {
		windows.WSACleanup()
		return 0, 0, nil, err
	}
	release = sync.OnceFunc(func() { windows.Closesocket(s); windows.WSACleanup() })
	for size := uint16(256); size >= 16; size /= 2 {
		var req [4]byte
		var resp [16]byte
		var n uint32
		binary.LittleEndian.PutUint16(req[2:], size)
		err = windows.WSAIoctl(s, acquire, &req[0], 4, &resp[0], 16, &n, nil, 0)
		if err != nil {
			continue
		}
		// INET_PORT_RANGE 中的 StartPort 是网络字节序，NumberOfPorts 是主机字节序。
		first = binary.BigEndian.Uint16(resp[:2])
		count = binary.LittleEndian.Uint16(resp[2:4])
		if n != 16 || first == 0 || count != size || int(first)+int(count) > 65536 {
			err = fmt.Errorf("系统返回无效的临时端口范围 (%d, %d, %d)", n, first, count)
			break
		}
		return first, count, release, nil
	}
	release()
	return 0, 0, nil, fmt.Errorf("保留临时端口失败 (IPv4 协议 %d): %w", proto, err)
}
