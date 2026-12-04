package mirror

import "testing"

func TestMatchPattern(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"original/*", "original/model.safetensors", true},
		{"original/*", "model.safetensors", false},
		{"*.safetensors", "model-00001-of-00002.safetensors", true},
		{"*.safetensors", "original/model.safetensors", true},
		{"metal/*", "metal/model.bin", true},
		{"*.json", "config.json", true},
		{"*.json", "README.md", false},
		{"model-0000?-of-00002.safetensors", "model-00001-of-00002.safetensors", true},
	}
	for _, c := range cases {
		if got := MatchPattern(c.pattern, c.path); got != c.want {
			t.Errorf("MatchPattern(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
	p := Params{Include: []string{"*.safetensors", "*.json"}, Exclude: []string{"original/*"}}
	if !p.Selected("config.json") || !p.Selected("model.safetensors") || p.Selected("original/model.safetensors") || p.Selected("metal/model.bin") {
		t.Fatal("Selected: include/exclude combination wrong")
	}
}
