// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package model

import "time"

// Inventory is what a credentialed scan reads from a host: its operating
// system and installed software. It is collected with read-only commands.
type Inventory struct {
	Host      string    `json:"host"`
	IP        string    `json:"ip"`
	Collected time.Time `json:"collected"`
	Method    string    `json:"method"` // "ssh" or "winrm"

	// OS is "linux", "darwin" or "windows".
	OS string `json:"os"`
	// DistroID is /etc/os-release's ID (debian, ubuntu, rhel, rocky,
	// almalinux, alpine, ...); VersionID its VERSION_ID ("12", "22.04",
	// "9.4"). For macOS, DistroID is "macos" and VersionID the version.
	DistroID   string `json:"distro_id,omitempty"`
	VersionID  string `json:"version_id,omitempty"`
	Codename   string `json:"codename,omitempty"`
	PrettyName string `json:"pretty_name,omitempty"`
	Kernel     string `json:"kernel,omitempty"`
	Arch       string `json:"arch,omitempty"`

	Packages []Package `json:"packages,omitempty"`

	// Windows only.
	WindowsProduct        string   `json:"windows_product,omitempty"`         // "Windows 11 Pro", "Windows Server 2022 Datacenter"
	WindowsBuild          string   `json:"windows_build,omitempty"`           // "10.0.22631.4460" (major.minor.build.UBR)
	WindowsDisplayVersion string   `json:"windows_display_version,omitempty"` // "23H2"
	KBs                   []string `json:"kbs,omitempty"`                     // installed updates, "KB5044284"
}

// Package is one installed package.
type Package struct {
	Name string `json:"name"`
	// Source is the source package (deb: Source field; rpm: SOURCERPM name),
	// which distribution advisories are written against. Empty means the same as Name.
	Source  string `json:"source,omitempty"`
	Version string `json:"version"` // full version as the package manager writes it, epoch included ("1:8.9p1-3ubuntu0.10", "2:8.7p1-38.el9")
	Arch    string `json:"arch,omitempty"`
	Format  string `json:"format"` // "deb", "rpm", "apk", "brew", "windows"
	Vendor  string `json:"vendor,omitempty"`
}

// PackageVuln is a CVE that applies to an installed package: the
// installed version is older than the version the advisory fixed it in.
type PackageVuln struct {
	CVE       string  `json:"cve"`
	Package   string  `json:"package"` // source package name, or product for Windows
	Installed string  `json:"installed"`
	Fixed     string  `json:"fixed,omitempty"`    // version, or KB for Windows
	Advisory  string  `json:"advisory,omitempty"` // DSA-..., USN-..., RHSA-..., or the KB article
	Source    string  `json:"source"`             // "debian", "ubuntu", "redhat", "alma", "rocky", "alpine", "osv", "microsoft"
	Severity  string  `json:"severity,omitempty"` // the advisory's own rating when it has no CVSS
	CVSS      float64 `json:"cvss,omitempty"`
	Summary   string  `json:"summary,omitempty"`
}
