package engine

import "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

func description(index int) string {
	luid, err := winipcfg.LUIDFromIndex(uint32(index))
	if err != nil {
		return "virtual"
	}
	row, err := luid.Interface()
	if err != nil {
		return "virtual"
	}
	return row.Description()
}
