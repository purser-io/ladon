package vuln

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// The scanners read package URLs slightly differently (Trivy takes a deb
// epoch from a qualifier and source packages from its own properties;
// Grype, through Syft, takes the epoch in the version and the source from
// the "upstream" qualifier), so each gets an SBOM in its own dialect.
const (
	flavorTrivy = "trivy"
	flavorGrype = "grype"
)

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	BOMRef     string        `json:"bom-ref"`
	Type       string        `json:"type"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type cdxBOM struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Version     int    `json:"version"`
	Metadata    struct {
		Component cdxComponent `json:"component"`
	} `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies,omitempty"`
}

// splitEpoch separates a deb version's epoch ("2:8.2-1" -> "2", "8.2-1").
func splitEpoch(v string) (epoch, rest string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if _, err := strconv.Atoi(v[:i]); err == nil {
			return v[:i], v[i+1:]
		}
	}
	return "", v
}

func purlEscape(s string) string {
	// PathEscape leaves "+" alone, which purl readers treat literally too.
	return strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
}

func debPURL(flavor string, d *Distro, p Package) string {
	epoch, rest := splitEpoch(p.Version)
	var b strings.Builder
	b.WriteString("pkg:deb/" + d.ID + "/" + purlEscape(p.Name) + "@")
	if flavor == flavorTrivy {
		b.WriteString(purlEscape(rest))
	} else {
		b.WriteString(purlEscape(p.Version))
	}
	q := []string{}
	if p.Arch != "" {
		q = append(q, "arch="+url.QueryEscape(p.Arch))
	}
	q = append(q, "distro="+d.ID+"-"+d.Version)
	if flavor == flavorTrivy && epoch != "" {
		q = append(q, "epoch="+epoch)
	}
	if flavor == flavorGrype && p.SrcName != "" && p.SrcName != p.Name {
		up := p.SrcName
		if p.SrcVersion != "" && p.SrcVersion != p.Version {
			up += "@" + p.SrcVersion
		}
		q = append(q, "upstream="+url.QueryEscape(up))
	}
	b.WriteString("?" + strings.Join(q, "&"))
	return b.String()
}

// pypiName applies PEP 503 normalisation, which package URLs require.
func pypiName(name string) string {
	name = strings.ToLower(name)
	var b strings.Builder
	prev := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !prev {
				b.WriteByte('-')
			}
			prev = true
			continue
		}
		prev = false
		b.WriteRune(r)
	}
	return b.String()
}

// buildSBOM renders packages as CycloneDX for one scanner. The bom-ref of
// each component is its index ("p<n>"), which both scanners echo back.
func buildSBOM(flavor, ecosystem string, d *Distro, pkgs []Package) ([]byte, error) {
	bom := cdxBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1}
	bom.Metadata.Component = cdxComponent{BOMRef: "root", Type: "application", Name: "ladon-inventory"}
	refs := make([]string, 0, len(pkgs))
	if ecosystem == EcoDeb && d != nil {
		os := cdxComponent{BOMRef: "os", Type: "operating-system", Name: d.ID, Version: d.Version}
		bom.Components = append(bom.Components, os)
		if flavor == flavorGrype {
			// Grype takes the distro from the document's subject.
			bom.Metadata.Component = cdxComponent{BOMRef: "root", Type: "operating-system", Name: d.ID, Version: d.Version}
		}
	}
	for i, p := range pkgs {
		ref := "p" + strconv.Itoa(i)
		c := cdxComponent{BOMRef: ref, Type: "library", Name: p.Name, Version: p.Version}
		switch ecosystem {
		case EcoDeb:
			if d == nil {
				continue
			}
			c.PURL = debPURL(flavor, d, p)
			if flavor == flavorTrivy {
				c.Properties = append(c.Properties, cdxProperty{"aquasecurity:trivy:PkgType", d.ID})
				src, srcVer := p.SrcName, p.SrcVersion
				if src == "" {
					src = p.Name
				}
				if srcVer == "" {
					srcVer = p.Version
				}
				epoch, rest := splitEpoch(srcVer)
				c.Properties = append(c.Properties, cdxProperty{"aquasecurity:trivy:SrcName", src}, cdxProperty{"aquasecurity:trivy:SrcVersion", rest})
				if epoch != "" {
					c.Properties = append(c.Properties, cdxProperty{"aquasecurity:trivy:SrcEpoch", epoch})
				}
			}
		case EcoPyPI:
			c.Name = pypiName(p.Name)
			c.PURL = "pkg:pypi/" + purlEscape(c.Name) + "@" + purlEscape(p.Version)
			if flavor == flavorTrivy {
				c.Properties = append(c.Properties, cdxProperty{"aquasecurity:trivy:PkgType", "python-pkg"})
			}
		}
		bom.Components = append(bom.Components, c)
		refs = append(refs, ref)
	}
	if ecosystem == EcoDeb && d != nil {
		bom.Dependencies = []cdxDependency{{Ref: "root", DependsOn: []string{"os"}}, {Ref: "os", DependsOn: refs}}
	} else {
		bom.Dependencies = []cdxDependency{{Ref: "root", DependsOn: refs}}
	}
	return json.Marshal(bom)
}
