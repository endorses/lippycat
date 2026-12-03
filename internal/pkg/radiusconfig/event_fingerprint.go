package radiusconfig

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/radius"
)

// RADIUSEventSelectionDigest identifies the ordinary command's compiled conjunction.
// Its generated per-criterion IDs describe positions, which have no selection meaning.
func (m *matcher) RADIUSEventSelectionDigest() [32]byte {
	group := m.group.Spec()
	for i := range group.Criteria {
		group.Criteria[i].FilterID = ""
	}
	slices.SortFunc(group.Criteria, func(a, b radius.PredicateSpec) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.TargetKind, b.TargetKind),
			cmp.Compare(a.MACProfile, b.MACProfile), cmp.Compare(a.Value, b.Value))
	})
	encoded, err := json.Marshal(struct {
		OperatorScope, ProfileRevision []byte
		Criteria                       []radius.PredicateSpec
	}{[]byte(group.Scope.OperatorScope), []byte(group.Scope.ProfileRevision), group.Criteria})
	if err != nil {
		panic("cannot encode compiled RADIUS criteria")
	}
	return sha256.Sum256(encoded)
}
