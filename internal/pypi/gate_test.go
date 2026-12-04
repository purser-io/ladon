package pypi

import "testing"

func TestCompareVersions(t *testing.T) {
	order := []string{"1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.2", "1.10", "2.0", "1!0.5"}
	for i := range order {
		for j := range order {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := CompareVersions(order[i], order[j]); got != want {
				t.Errorf("CompareVersions(%q, %q) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
	if CompareVersions("2.0", "2.0.0") != 0 || CompareVersions("1.0+local", "1.0") != 0 {
		t.Error("trailing zeros and local labels do not change the order")
	}
}
