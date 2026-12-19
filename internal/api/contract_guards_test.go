package api

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// TestAttentionContractNamesEverySection: the audit-history contract lists
// the Attention section kinds by hand. It fell four kinds behind as sections
// were added, so a client generated from it rejected real answers. It must
// list exactly store.AttentionSectionKinds, in order.
func TestAttentionContractNamesEverySection(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api/audit-history.openapi.json")
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties struct {
					Sections struct {
						Items struct {
							Properties struct {
								Kind struct {
									Enum []string `json:"enum"`
								} `json:"kind"`
							} `json:"properties"`
						} `json:"items"`
					} `json:"sections"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err != nil || json.Unmarshal(raw, &document) != nil {
		t.Fatal("audit-history contract unreadable", err)
	}
	if got := document.Components.Schemas["Attention"].Properties.Sections.Items.Properties.Kind.Enum; !slices.Equal(got, store.AttentionSectionKinds) {
		t.Fatalf("the contract lists %v, the server's sections are %v", got, store.AttentionSectionKinds)
	}
}
