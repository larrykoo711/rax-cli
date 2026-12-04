package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// VerifyCredentials holds the Service Principal inputs needed for live verification.
type VerifyCredentials struct {
	TenantID     string
	ClientID     string
	ClientSecret string
}

// VerifyResult summarizes live ARM & Monitor token minting or sealed envelope validation.
type VerifyResult struct {
	OK                bool           `json:"ok"`
	Sealed            bool           `json:"sealed,omitempty"`
	KeyID             string         `json:"keyId,omitempty"`
	CreatedAt         string         `json:"createdAt,omitempty"`
	VerifiedAtOnboard bool           `json:"verifiedAtOnboard,omitempty"`
	TenantID          string         `json:"tenantId"`
	TenantDisplayName string         `json:"tenantDisplayName,omitempty"`
	TenantDomain      string         `json:"tenantDomain,omitempty"`
	AuthorizedByEmail string         `json:"authorizedByEmail,omitempty"`
	Slug              string         `json:"slug,omitempty"`
	ClientID          string         `json:"clientId"`
	SecretExpiresAt   string         `json:"secretExpiresAt,omitempty"`
	ARMTokenOK        bool           `json:"armTokenOk,omitempty"`
	MonitorOK         bool           `json:"monitorTokenOk,omitempty"`
	Subscriptions     []Subscription `json:"subscriptions"`
	Note              string         `json:"note,omitempty"`
	Error             string         `json:"error,omitempty"`
}

// BundleListItem summarizes one sealed onboarding bundle file discovered on disk.
type BundleListItem struct {
	FileName          string `json:"fileName"`
	Path              string `json:"path"`
	Valid             bool   `json:"valid"`
	TenantID          string `json:"tenantId,omitempty"`
	TenantDisplayName string `json:"tenantDisplayName,omitempty"`
	TenantDomain      string `json:"tenantDomain,omitempty"`
	AuthorizedByEmail string `json:"authorizedByEmail,omitempty"`
	Slug              string `json:"slug,omitempty"`
	SubscriptionCount int    `json:"subscriptionCount"`
	CreatedAt         string `json:"createdAt,omitempty"`
	SecretExpiresAt   string `json:"secretExpiresAt,omitempty"`
	Error             string `json:"error,omitempty"`
}

// ListSealedBundles inspects all *.rax.enc.json files in dir (defaulting to ~/Downloads/rax-cli),
// sorted newest-first by file modification time, without exposing any secrets.
func ListSealedBundles(dir string) ([]BundleListItem, error) {
	targetDir := strings.TrimSpace(dir)
	if targetDir == "" {
		targetDir = DefaultBundleDir()
	} else if strings.HasPrefix(targetDir, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			targetDir = filepath.Join(home, targetDir[2:])
		}
	}

	entries, err := os.ReadDir(targetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BundleListItem{}, nil
		}
		return nil, fmt.Errorf("read bundle directory %s: %w", targetDir, err)
	}

	type fileEntry struct {
		name    string
		path    string
		modUnix int64
	}
	files := make([]fileEntry, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".rax.enc.json") {
			continue
		}
		var modUnix int64
		if info, infoErr := e.Info(); infoErr == nil {
			modUnix = info.ModTime().UnixNano()
		}
		files = append(files, fileEntry{
			name:    e.Name(),
			path:    filepath.Join(targetDir, e.Name()),
			modUnix: modUnix,
		})
	}

	sort.Slice(files, func(i, j int) bool {
		if files[i].modUnix != files[j].modUnix {
			return files[i].modUnix > files[j].modUnix
		}
		return files[i].name > files[j].name
	})

	items := make([]BundleListItem, 0, len(files))
	for _, f := range files {
		res, isSealed, iErr := InspectSealedBundle(f.path)
		if !isSealed || iErr != nil || res == nil {
			msg := "invalid sealed bundle"
			if iErr != nil {
				msg = iErr.Error()
			}
			items = append(items, BundleListItem{
				FileName: f.name,
				Path:     f.path,
				Valid:    false,
				Error:    msg,
			})
			continue
		}
		items = append(items, BundleListItem{
			FileName:          f.name,
			Path:              f.path,
			Valid:             true,
			TenantID:          res.TenantID,
			TenantDisplayName: res.TenantDisplayName,
			TenantDomain:      res.TenantDomain,
			AuthorizedByEmail: res.AuthorizedByEmail,
			Slug:              res.Slug,
			SubscriptionCount: len(res.Subscriptions),
			CreatedAt:         res.CreatedAt,
			SecretExpiresAt:   res.SecretExpiresAt,
		})
	}
	return items, nil
}

// InspectSealedBundle checks whether a file is an encrypted rax-azure-sealed-bundle/v1 envelope
// and validates its structural integrity without requiring the server private key.
func InspectSealedBundle(path string) (*VerifyResult, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read bundle file: %w", err)
	}
	var peek struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &peek); err != nil {
		return nil, false, fmt.Errorf("invalid bundle JSON: %w", err)
	}
	if peek.Schema != SealedBundleSchema {
		return nil, false, nil
	}

	var doc SealedOnboardBundle
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, true, fmt.Errorf("malformed sealed bundle: %w", err)
	}
	if doc.Alg != SealedBundleAlg || doc.KeyID == "" {
		return nil, true, errors.New("sealed bundle has invalid alg or keyId")
	}
	if doc.Sealed.EK == "" || doc.Sealed.IV == "" || doc.Sealed.CT == "" {
		return nil, true, errors.New("sealed bundle is missing encrypted payload fields")
	}
	if doc.Metadata.TenantID == "" || doc.Metadata.ClientID == "" {
		return nil, true, errors.New("sealed bundle metadata is missing tenantId or clientId")
	}

	subs := make([]Subscription, 0, len(doc.Metadata.Subscriptions))
	for _, s := range doc.Metadata.Subscriptions {
		subs = append(subs, Subscription{
			SubscriptionID: s.ID,
			DisplayName:    s.Name,
			State:          "Enabled",
			TenantID:       doc.Metadata.TenantID,
		})
	}

	return &VerifyResult{
		OK:                true,
		Sealed:            true,
		KeyID:             doc.KeyID,
		CreatedAt:         doc.CreatedAt,
		VerifiedAtOnboard: doc.Metadata.Verified,
		TenantID:          doc.Metadata.TenantID,
		TenantDisplayName: doc.Metadata.TenantDisplayName,
		TenantDomain:      doc.Metadata.TenantDomain,
		AuthorizedByEmail: doc.Metadata.AuthorizedByEmail,
		Slug:              doc.Metadata.Slug,
		ClientID:          doc.Metadata.ClientID,
		SecretExpiresAt:   doc.Metadata.SecretExpiresAt,
		ARMTokenOK:        doc.Metadata.Verified,
		MonitorOK:         doc.Metadata.Verified,
		Subscriptions:     subs,
		Note:              "Encrypted with Rax platform public key (RSA-OAEP-256+AES-256-GCM); only Rax Console can decrypt clientSecret.",
	}, true, nil
}

// Verify tests a Service Principal live against Entra ARM token, Monitor Data Plane token,
// and ARM subscription discovery (called strictly in-memory during onboarding).
func (o *Onboarder) Verify(ctx context.Context, creds VerifyCredentials) (*VerifyResult, error) {
	res := &VerifyResult{
		TenantID: creds.TenantID,
		ClientID: creds.ClientID,
	}
	if creds.TenantID == "" || creds.ClientID == "" || creds.ClientSecret == "" {
		return nil, errors.New("tenantId, clientId, and clientSecret are required")
	}

	armTok, err := o.Auth.FetchServicePrincipalToken(ctx, creds.TenantID, creds.ClientID, creds.ClientSecret, ScopeARMApp)
	if err != nil {
		res.Error = fmt.Sprintf("ARM token failed: %v", err)
		return res, err
	}
	res.ARMTokenOK = true

	if _, err := o.Auth.FetchServicePrincipalToken(ctx, creds.TenantID, creds.ClientID, creds.ClientSecret, ScopeMonitorApp); err != nil {
		res.Error = fmt.Sprintf("Monitor Data Plane token failed: %v", err)
		return res, err
	}
	res.MonitorOK = true

	subs, err := o.ARM.ListSubscriptions(ctx, armTok.AccessToken)
	if err != nil {
		res.Error = fmt.Sprintf("List subscriptions failed: %v", err)
		return res, err
	}
	res.Subscriptions = subs
	res.OK = true
	return res, nil
}
