package azure

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultSealPublicKeyParsesAsRSA2048(t *testing.T) {
	pub, err := ParseRSAPublicKeyPEM(DefaultSealPublicKeyPEM)
	if err != nil {
		t.Fatalf("ParseRSAPublicKeyPEM failed: %v", err)
	}
	if pub.Size() != 256 {
		t.Fatalf("expected 2048-bit (256-byte) RSA key, got %d bytes", pub.Size())
	}
}

func TestSealAndUnsealRoundTripAndAADTamperDetection(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	spkiBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal SPKI: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiBytes}))

	bundle := OnboardBundle{
		Schema:          "rax-azure-tenant-bundle/v1",
		TenantID:        "11111111-2222-3333-4444-555555555555",
		Slug:            "contoso01",
		AppName:         "rax-managed-sp-contoso01",
		ClientID:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		SPObjectID:      "sp-obj-1",
		ClientSecret:    "super-secret-value-9999",
		SecretExpiresAt: "2027-11-26T00:00:00Z",
		FreezeRoleMode:  "custom",
	}

	now := time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)
	sealed, err := SealBundle(bundle, true, now, "test-kid", pubPEM)
	if err != nil {
		t.Fatalf("SealBundle failed: %v", err)
	}
	if sealed.Schema != SealedBundleSchema || sealed.Alg != SealedBundleAlg || sealed.KeyID != "test-kid" {
		t.Fatalf("unexpected envelope header: %+v", sealed)
	}
	if sealed.Metadata.SecretMasked != "***9999" || !sealed.Metadata.Verified {
		t.Fatalf("unexpected metadata: %+v", sealed.Metadata)
	}

	// Valid round-trip decryption.
	plain, err := UnsealBundle(sealed, priv)
	if err != nil {
		t.Fatalf("UnsealBundle failed: %v", err)
	}
	if plain.ClientSecret != "super-secret-value-9999" || plain.TenantID != bundle.TenantID || plain.ClientID != bundle.ClientID {
		t.Fatalf("decrypted payload mismatch: %+v", plain)
	}

	// Tampering with AAD-authenticated metadata must fail decryption.
	tampered := *sealed
	tampered.Metadata.TenantID = "99999999-2222-3333-4444-555555555555"
	if _, err := UnsealBundle(&tampered, priv); err == nil {
		t.Fatalf("expected AAD tamper to fail decryption, but succeeded")
	}
}

func TestDefaultBundleOutputPathUsesDownloadsRaxCLI(t *testing.T) {
	jst := time.FixedZone("JST", 9*3600)
	now := time.Date(2026, 11, 26, 15, 30, 45, 0, jst)
	p := DefaultBundleOutputPath("Contoso 01!", now)
	if !strings.Contains(p, filepath.Join("Downloads", "rax-cli")) {
		t.Fatalf("expected path under Downloads/rax-cli, got %s", p)
	}
	if !strings.HasSuffix(p, "rax-contoso-01-20261126-153045.rax.enc.json") {
		t.Fatalf("unexpected filename: %s", p)
	}
}

func TestBuildBundleFileLabelPlanA(t *testing.T) {
	cases := []struct {
		name         string
		explicitSlug string
		autoSlug     string
		displayName  string
		email        string
		tenantID     string
		want         string
	}{
		{
			name:        "matching display name and domain with generic admin email",
			autoSlug:    "northwind",
			displayName: "Northwind",
			email:       "admin@northwind.onmicrosoft.com",
			tenantID:    "11111111-2222-3333-4444-555555555555",
			want:        "northwind",
		},
		{
			name:        "distinct display name and domain slug",
			autoSlug:    "acmecloud",
			displayName: "BLUE HORIZON",
			email:       "ops@acmecloud.onmicrosoft.com",
			tenantID:    "22222222-3333-4444-5555-666666666666",
			want:        "blue-horizon-acmecloud",
		},
		{
			name:        "corporate suffixes stripped cleanly",
			autoSlug:    "fab3d",
			displayName: "Fabrikam Technology Co. Ltd",
			email:       "admin@fab3d.onmicrosoft.com",
			tenantID:    "33333333-4444-5555-6666-777777777777",
			want:        "fabrikam-fab3d",
		},
		{
			name:        "multi-word display name with numbered domain",
			autoSlug:    "meridian66",
			displayName: "Meridian Network",
			email:       "admin@Meridian66.onmicrosoft.com",
			tenantID:    "44444444-5555-6666-7777-888888888888",
			want:        "meridian-network-meridian66",
		},
		{
			name:        "same org and domain with non-generic operator email",
			autoSlug:    "alpineops",
			displayName: "alpineops",
			email:       "alex@alpineops.onmicrosoft.com",
			tenantID:    "55555555-6666-7777-8888-999999999999",
			want:        "alpineops-alex",
		},
		{
			name:        "prefix match deduplicates org and appends non-generic email user",
			autoSlug:    "solaris01",
			displayName: "solaris",
			email:       "alex@solaris01.onmicrosoft.com",
			tenantID:    "66666666-7777-8888-9999-aaaaaaaaaaaa",
			want:        "solaris01-alex",
		},
		{
			name:        "personal email with Default Directory falls back to email user + short tenantId",
			autoSlug:    "az-11111111",
			displayName: "Default Directory",
			email:       "alice.chen@gmail.com",
			tenantID:    "11111111-2222-3333-4444-555555555555",
			want:        "alice.chen-11111111",
		},
		{
			name:         "explicit --slug always wins verbatim",
			explicitSlug: "prod-east",
			autoSlug:     "acmecloud",
			displayName:  "BLUE HORIZON",
			email:        "ops@acmecloud.onmicrosoft.com",
			tenantID:     "22222222-3333-4444-5555-666666666666",
			want:         "prod-east",
		},
		{
			name:        "non-ASCII display name falls back cleanly to domain slug",
			autoSlug:    "demo01",
			displayName: "示例公司",
			email:       "admin@demo01.onmicrosoft.com",
			tenantID:    "77777777-8888-9999-aaaa-bbbbbbbbbbbb",
			want:        "demo01",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildBundleFileLabel(tc.explicitSlug, tc.autoSlug, tc.displayName, tc.email, tc.tenantID)
			if got != tc.want {
				t.Fatalf("BuildBundleFileLabel() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestListSealedBundlesReadsMetadataWithoutSecrets(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 4, 6, 30, 0, 0, time.UTC)
	sealed, err := SealBundle(OnboardBundle{
		Schema:            "rax-azure-tenant-bundle/v1",
		TenantID:          "11111111-2222-3333-4444-555555555555",
		Slug:              "northwind",
		AppName:           "rax-managed-sp-northwind",
		TenantDisplayName: "Northwind Cloud",
		TenantDomain:      "northwind.onmicrosoft.com",
		AuthorizedByEmail: "admin@northwind.onmicrosoft.com",
		ClientID:          "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		SPObjectID:        "sp-1",
		ClientSecret:      "secret-never-exposed-1234",
		SecretExpiresAt:   "2027-12-04T06:30:00Z",
		FreezeRoleMode:    "custom",
		Subscriptions: []OnboardBundleSubscription{
			{ID: "sub-1", Name: "Sub 1", SubscriptionID: "sub-1"},
			{ID: "sub-2", Name: "Sub 2", SubscriptionID: "sub-2"},
		},
	}, true, now, DefaultSealKeyID, "")
	if err != nil {
		t.Fatalf("SealBundle failed: %v", err)
	}
	raw, _ := json.MarshalIndent(sealed, "", "  ")
	bundlePath := filepath.Join(tmp, "azure-20261204-062933.rax.enc.json")
	if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	items, err := ListSealedBundles(tmp)
	if err != nil {
		t.Fatalf("ListSealedBundles failed: %v", err)
	}
	if len(items) != 1 || !items[0].Valid {
		t.Fatalf("expected 1 valid bundle, got %+v", items)
	}
	if items[0].TenantDisplayName != "Northwind Cloud" || items[0].TenantDomain != "northwind.onmicrosoft.com" || items[0].SubscriptionCount != 2 {
		t.Fatalf("unexpected bundle metadata: %+v", items[0])
	}
}
