package proxmox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const maxAPIResponseBytes = 4 << 20 // 4 MiB safety cap

// DiscoverRequest holds Proxmox VE API Token connection parameters.
type DiscoverRequest struct {
	BaseURL            string `json:"base_url"`
	TokenID            string `json:"token_id"`
	TokenSecret        string `json:"token_secret"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	OnlyRunning        bool   `json:"only_running"`
}

// Guest represents a discovered Proxmox QEMU VM or LXC container.
type Guest struct {
	Node   string   `json:"node"`
	VMID   int      `json:"vmid"`
	Name   string   `json:"name"`
	Kind   string   `json:"kind"` // vm | lxc
	Status string   `json:"status"`
	Host   string   `json:"host"`
	Tags   []string `json:"tags,omitempty"`
}

type pveEnvelope[T any] struct {
	Data T `json:"data"`
}

type pveNode struct {
	Node   string `json:"node"`
	Status string `json:"status"`
}

type pveGuestItem struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Tags     string `json:"tags"`
	Template int    `json:"template"`
}

type pveLXCIface struct {
	Name  string `json:"name"`
	Inet  string `json:"inet"`
	Inet6 string `json:"inet6"`
}

type pveAgentResp struct {
	Result []struct {
		Name        string `json:"name"`
		IPAddresses []struct {
			IPAddressType string `json:"ip-address-type"`
			IPAddress     string `json:"ip-address"`
		} `json:"ip-addresses"`
	} `json:"result"`
}

func sanitizeBaseURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("URL Proxmox requise (ex. https://pve.lan:8006)")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("URL Proxmox invalide: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("l'URL Proxmox doit utiliser HTTPS (ex. https://pve.lan:8006)")
	}
	if u.Host == "" {
		return nil, errors.New("hôte Proxmox manquant dans l'URL")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func validateHeaderToken(val, field string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%s Proxmox requis", field)
	}
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contient des caractères de contrôle invalides", field)
		}
	}
	return nil
}

// Discover queries the Proxmox VE API in read-only mode to list VMs and LXC containers with their IPs.
func Discover(ctx context.Context, req DiscoverRequest) ([]Guest, error) {
	baseURL, err := sanitizeBaseURL(req.BaseURL)
	if err != nil {
		return nil, err
	}
	tokenID := strings.TrimSpace(req.TokenID)
	tokenSecret := strings.TrimSpace(req.TokenSecret)
	if err := validateHeaderToken(tokenID, "Token ID"); err != nil {
		return nil, err
	}
	if err := validateHeaderToken(tokenSecret, "Token Secret"); err != nil {
		return nil, err
	}

	authHeader := "PVEAPIToken=" + tokenID + "=" + tokenSecret
	originHost := baseURL.Host

	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: req.InsecureSkipVerify, //nolint:gosec // explicit opt-in for self-signed homelab PVE certs
			},
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("trop de redirections HTTP")
			}
			if !strings.EqualFold(r.URL.Scheme, "https") || !strings.EqualFold(r.URL.Host, originHost) {
				return errors.New("redirection hors de l'hôte Proxmox refusée")
			}
			return nil
		},
	}

	getJSON := func(apiPath string, dest any) error {
		reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		fullURL := baseURL.String() + "/api2/json" + apiPath
		httpReq, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
		if reqErr != nil {
			return reqErr
		}
		httpReq.Header.Set("Authorization", authHeader)
		httpReq.Header.Set("Accept", "application/json")

		resp, doErr := httpClient.Do(httpReq)
		if doErr != nil {
			return fmt.Errorf("proxmox api: %s", strings.ReplaceAll(doErr.Error(), tokenSecret, "[REDACTED]"))
		}
		defer func() { _ = resp.Body.Close() }()

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("proxmox HTTP %d sur %s", resp.StatusCode, apiPath)
		}
		return json.Unmarshal(body, dest)
	}

	var nodesEnv pveEnvelope[[]pveNode]
	if err := getJSON("/nodes", &nodesEnv); err != nil {
		return nil, err
	}

	var guests []Guest
	for _, n := range nodesEnv.Data {
		if n.Node == "" || (n.Status != "" && n.Status != "online") {
			continue
		}
		nodePath := "/nodes/" + url.PathEscape(n.Node)

		var lxcEnv pveEnvelope[[]pveGuestItem]
		if err := getJSON(nodePath+"/lxc", &lxcEnv); err == nil {
			for _, item := range lxcEnv.Data {
				if item.Template == 1 {
					continue
				}
				if req.OnlyRunning && item.Status != "running" {
					continue
				}
				ip := resolveLXCIP(getJSON, nodePath, item.VMID)
				name := sanitizeGuestName(item.Name, fmt.Sprintf("lxc-%d", item.VMID))
				guests = append(guests, Guest{
					Node:   n.Node,
					VMID:   item.VMID,
					Name:   name,
					Kind:   "lxc",
					Status: item.Status,
					Host:   ip,
					Tags:   parseProxmoxTags(item.Tags, n.Node),
				})
			}
		}

		var qemuEnv pveEnvelope[[]pveGuestItem]
		if err := getJSON(nodePath+"/qemu", &qemuEnv); err == nil {
			for _, item := range qemuEnv.Data {
				if item.Template == 1 {
					continue
				}
				if req.OnlyRunning && item.Status != "running" {
					continue
				}
				ip := resolveQEMUIP(getJSON, nodePath, item.VMID, item.Status == "running")
				name := sanitizeGuestName(item.Name, fmt.Sprintf("vm-%d", item.VMID))
				guests = append(guests, Guest{
					Node:   n.Node,
					VMID:   item.VMID,
					Name:   name,
					Kind:   "vm",
					Status: item.Status,
					Host:   ip,
					Tags:   parseProxmoxTags(item.Tags, n.Node),
				})
			}
		}
	}

	sort.Slice(guests, func(i, j int) bool {
		if guests[i].Node != guests[j].Node {
			return guests[i].Node < guests[j].Node
		}
		return guests[i].VMID < guests[j].VMID
	})
	return guests, nil
}

func resolveLXCIP(getJSON func(string, any) error, nodePath string, vmid int) string {
	var ifEnv pveEnvelope[[]pveLXCIface]
	if err := getJSON(fmt.Sprintf("%s/lxc/%d/interfaces", nodePath, vmid), &ifEnv); err == nil {
		var candidates []string
		for _, iface := range ifEnv.Data {
			if iface.Name == "lo" || strings.HasPrefix(iface.Name, "docker") || strings.HasPrefix(iface.Name, "br-") || strings.HasPrefix(iface.Name, "veth") {
				continue
			}
			if ip := stripCIDR(iface.Inet); isUsableIP(ip) {
				candidates = append(candidates, ip)
			}
		}
		if len(candidates) > 0 {
			return candidates[0]
		}
	}

	var cfgEnv pveEnvelope[map[string]any]
	if err := getJSON(fmt.Sprintf("%s/lxc/%d/config", nodePath, vmid), &cfgEnv); err == nil {
		if ip := extractConfigIP(cfgEnv.Data); ip != "" {
			return ip
		}
	}
	return ""
}

func resolveQEMUIP(getJSON func(string, any) error, nodePath string, vmid int, running bool) string {
	if running {
		var agEnv pveEnvelope[pveAgentResp]
		if err := getJSON(fmt.Sprintf("%s/qemu/%d/agent/network-get-interfaces", nodePath, vmid), &agEnv); err == nil {
			var v4, v6 []string
			for _, iface := range agEnv.Data.Result {
				if iface.Name == "lo" || strings.HasPrefix(iface.Name, "docker") || strings.HasPrefix(iface.Name, "br-") || strings.HasPrefix(iface.Name, "veth") {
					continue
				}
				for _, addr := range iface.IPAddresses {
					ip := stripCIDR(addr.IPAddress)
					if !isUsableIP(ip) {
						continue
					}
					if strings.Contains(ip, ":") {
						v6 = append(v6, ip)
					} else {
						v4 = append(v4, ip)
					}
				}
			}
			if len(v4) > 0 {
				return v4[0]
			}
			if len(v6) > 0 {
				return v6[0]
			}
		}
	}

	var cfgEnv pveEnvelope[map[string]any]
	if err := getJSON(fmt.Sprintf("%s/qemu/%d/config", nodePath, vmid), &cfgEnv); err == nil {
		if ip := extractConfigIP(cfgEnv.Data); ip != "" {
			return ip
		}
	}
	return ""
}

var configIPRe = regexp.MustCompile(`(?:^|,)ip=([0-9a-fA-F.:]+)/[0-9]+`)

func extractConfigIP(cfg map[string]any) string {
	keys := []string{"net0", "net1", "ipconfig0", "ipconfig1"}
	for _, k := range keys {
		raw, ok := cfg[k].(string)
		if !ok {
			continue
		}
		if m := configIPRe.FindStringSubmatch(raw); len(m) >= 2 {
			if isUsableIP(m[1]) {
				return m[1]
			}
		}
	}
	return ""
}

func stripCIDR(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	return s
}

func isUsableIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

func sanitizeGuestName(name, fallback string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return fallback
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func parseProxmoxTags(raw, node string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" {
			return
		}
		low := strings.ToLower(t)
		if _, ok := seen[low]; ok {
			return
		}
		seen[low] = struct{}{}
		out = append(out, t)
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ',' || r == ' '
	}) {
		add(part)
	}
	add("proxmox")
	if node != "" {
		add(node)
	}
	return out
}
