package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDomainCacheCompleteRequiresBothNonEmptyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	if domainCacheComplete(dir) {
		t.Fatal("empty cache directory reported complete")
	}
	if err := os.WriteFile(filepath.Join(dir, "domains"), []byte("domain.example\tExample\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if domainCacheComplete(dir) {
		t.Fatal("cache without groups file reported complete")
	}
	if err := os.WriteFile(filepath.Join(dir, "groups"), []byte("domain.example\tcategory-example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !domainCacheComplete(dir) {
		t.Fatal("complete nonempty cache was not recognized")
	}
	if err := os.WriteFile(filepath.Join(dir, "groups"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if domainCacheComplete(dir) {
		t.Fatal("empty groups file reported complete")
	}
	if err := os.Remove(filepath.Join(dir, "groups")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "groups"), 0700); err != nil {
		t.Fatal(err)
	}
	if domainCacheComplete(dir) {
		t.Fatal("directory in place of groups file reported complete")
	}
}
