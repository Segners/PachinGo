package proxmox_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Segners/PachinGo/internal/proxmox"
)

func TestDiscoverVMsAndLXC(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=audit@pve!ro=sec123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"node":"pve-01","status":"online"}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-01/lxc", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"vmid":101,"name":"app-lxc","status":"running","tags":"prod;web"}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-01/lxc/101/interfaces", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"name":"lo","inet":"127.0.0.1/8"},{"name":"eth0","inet":"10.0.10.21/24"}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-01/qemu", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"vmid":200,"name":"db-vm","status":"running","tags":"prod;db"},{"vmid":9000,"name":"tpl","template":1}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-01/qemu/200/agent/network-get-interfaces", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"result":[{"name":"ens18","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"10.0.10.50"}]}]}}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	guests, err := proxmox.Discover(context.Background(), proxmox.DiscoverRequest{
		BaseURL:            srv.URL,
		TokenID:            "audit@pve!ro",
		TokenSecret:        "sec123",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(guests) != 2 {
		t.Fatalf("expected 2 guests, got %+v", guests)
	}
	if guests[0].Kind != "lxc" || guests[0].Host != "10.0.10.21" {
		t.Fatalf("unexpected lxc guest: %+v", guests[0])
	}
	if guests[1].Kind != "vm" || guests[1].Host != "10.0.10.50" {
		t.Fatalf("unexpected vm guest: %+v", guests[1])
	}
}

func TestDiscoverRejectsHTTP(t *testing.T) {
	_, err := proxmox.Discover(context.Background(), proxmox.DiscoverRequest{
		BaseURL:     "http://pve.lan:8006",
		TokenID:     "u@pam!t",
		TokenSecret: "s",
	})
	if err == nil {
		t.Fatal("expected HTTP URL rejection")
	}
}

func TestDiscoverConfigFallbackOnlyRunningAndHeaderValidation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/nodes", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"node":"pve-02","status":"online"}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-02/lxc", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"vmid":102,"name":"stopped-lxc","status":"stopped","tags":"staging"}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-02/lxc/102/interfaces", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not running", http.StatusInternalServerError)
	})
	mux.HandleFunc("/api2/json/nodes/pve-02/lxc/102/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"net0":"name=eth0,bridge=vmbr0,ip=10.0.20.15/24,gw=10.0.20.1"}}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-02/qemu", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"vmid":205,"name":"cloud-vm","status":"stopped"}]}`))
	})
	mux.HandleFunc("/api2/json/nodes/pve-02/qemu/205/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"ipconfig0":"ip=10.0.20.55/24,gw=10.0.20.1"}}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	// OnlyRunning=false must include stopped guests and resolve static net0 / ipconfig0 IPs.
	guests, err := proxmox.Discover(context.Background(), proxmox.DiscoverRequest{
		BaseURL:            srv.URL,
		TokenID:            "audit@pve!ro",
		TokenSecret:        "sec",
		InsecureSkipVerify: true,
		OnlyRunning:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(guests) != 2 || guests[0].Host != "10.0.20.15" || guests[1].Host != "10.0.20.55" {
		t.Fatalf("expected static config IPs, got %+v", guests)
	}

	// OnlyRunning=true must skip stopped guests.
	runningOnly, err := proxmox.Discover(context.Background(), proxmox.DiscoverRequest{
		BaseURL:            srv.URL,
		TokenID:            "audit@pve!ro",
		TokenSecret:        "sec",
		InsecureSkipVerify: true,
		OnlyRunning:        true,
	})
	if err != nil || len(runningOnly) != 0 {
		t.Fatalf("expected 0 running guests, got %+v err=%v", runningOnly, err)
	}

	// CRLF header injection in token must be rejected before dialing.
	if _, err := proxmox.Discover(context.Background(), proxmox.DiscoverRequest{
		BaseURL:     srv.URL,
		TokenID:     "audit@pve!ro\r\nX-Evil: 1",
		TokenSecret: "sec",
	}); err == nil {
		t.Fatal("expected control-character token rejection")
	}
}
