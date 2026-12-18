package apiserver

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"netbridge/internal/config"
	"netbridge/internal/engine"
	"netbridge/internal/logbuf"
	"netbridge/internal/server"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestJoinAndLocalAccess(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Options{Fake: true, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if err = eng.Start(); err != nil {
		t.Fatal(err)
	}
	defer eng.Stop()
	srv, err := server.Open(t.TempDir(), "pass", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	api := New(eng, logbuf.New(), slog.Default())
	if _, err = api.Listen("0.0.0.0:0"); err == nil {
		api.ln.Close()
		t.Fatal("accepted non-local listen")
	}
	addr, err := api.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.ln.Close()
	post := func(pin, pass, origin string, want int) map[string]string {
		t.Helper()
		body := fmt.Sprintf(`{"server":%q,"password":%q,"pin":%q,"subnets":[]}`, srv.UDPAddr(), pass, pin)
		req, _ := http.NewRequest("POST", "http://"+addr+"/api/networks", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var obj map[string]string
		json.NewDecoder(res.Body).Decode(&obj)
		if res.StatusCode != want {
			t.Fatalf("status %d, want %d: %v", res.StatusCode, want, obj)
		}
		return obj
	}
	post("", "pass", "https://unrelated.invalid", 403)
	pin := post("", "pass", "", 409)["pin"]
	if pin != srv.Pin() {
		t.Fatal("fingerprint missing")
	}
	failed := post(pin, "wrong", "", 400)
	if failed["code"] != "password" || !strings.Contains(failed["error"], "口令错误") || strings.Contains(failed["detail"], "wrong") {
		t.Fatal("missing or unsafe password error", failed)
	}
	post(pin, "pass", "http://"+addr, 200)
	n := eng.Snapshot().Networks[0]
	if !n.Running || n.AutoShare || n.Name != "main" {
		t.Fatal(n)
	}
	post(pin, "pass", "", 400)
}

func TestSwitchServerKeepsWorkingNetworkOnFailure(t *testing.T) {
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listen := func(password string) *server.Server {
		t.Helper()
		srv, err := server.Open(t.TempDir(), password, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Listen(0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		return srv
	}
	a, b := listen("first"), listen("second")
	eng, err := engine.New(engine.Options{Fake: true, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if err = eng.Start(); err != nil {
		t.Fatal(err)
	}
	defer eng.Stop()
	if err = eng.Connect("main", a.UDPAddr().String(), "first", a.Pin(), []string{}, ""); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	api := New(eng, logbuf.New(), slog.Default())
	addr, err := api.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.ln.Close()
	post := func(pin, password string, replace bool, want int) map[string]string {
		t.Helper()
		body := fmt.Sprintf(`{"server":%q,"password":%q,"pin":%q,"replace":%t,"autoShare":true}`, b.UDPAddr().String(), password, pin, replace)
		res, err := http.Post("http://"+addr+"/api/networks", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var result map[string]string
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil || res.StatusCode != want {
			t.Fatalf("want %d, got %d %v %v", want, res.StatusCode, result, err)
		}
		if want != http.StatusOK {
			networks := eng.Snapshot().Networks
			saved, err := store.Load()
			if err != nil || !reflect.DeepEqual(saved, before) || len(networks) != 1 || networks[0].Server != a.UDPAddr().String() || !networks[0].Running || networks[0].AutoShare {
				t.Fatal("failed switch replaced original network", networks, err)
			}
		}
		return result
	}
	post(b.Pin(), "second", false, 400)
	if post("", "second", true, 409)["pin"] != b.Pin() {
		t.Fatal("missing new server fingerprint")
	}
	post(a.Pin(), "second", true, 400)
	if !strings.Contains(post(b.Pin(), "incorrect", true, 400)["error"], "口令错误") {
		t.Fatal("missing password error")
	}
	tmp := filepath.Join(store.Dir(), "config.json.tmp")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(post(b.Pin(), "second", true, 400)["error"], "写入配置失败") {
		t.Fatal("did not attempt save")
	}
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	post(b.Pin(), "second", true, 200)
	n := eng.Snapshot().Networks
	if len(n) != 1 || n[0].Server != b.UDPAddr().String() || !n[0].Running || !n[0].AutoShare {
		t.Fatal("new network not active", n)
	}
	saved, err := store.Load()
	if err != nil || saved.PrivateKey != before.PrivateKey || len(saved.Networks) != 1 || saved.Networks[0].Pin != b.Pin() || len(saved.Archived) != 0 {
		t.Fatal("wrong settings after switch", err)
	}
}
