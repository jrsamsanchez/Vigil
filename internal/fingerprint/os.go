// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// sshPackage reads the package build Debian and Ubuntu write into the
// OpenSSH banner: "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" is package version
// 1:8.9p1-3ubuntu0.10 of the openssh source package.
var sshPackage = regexp.MustCompile(`^SSH-2\.0-OpenSSH_(\d+\.\d+(?:\.\d+)?p\d+) (Ubuntu|Debian|Raspbian)-([0-9A-Za-z.+~]+)`)

// ubuntuByOpenSSH is the Ubuntu release that shipped each OpenSSH version.
var ubuntuByOpenSSH = map[string]string{
	"6.6.1p1": "14.04", "6.6p1": "14.04", "7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04",
	"8.9p1": "22.04", "9.3p1": "23.10", "9.6p1": "24.04", "9.7p1": "24.10", "9.9p1": "25.04",
	"10.0p1": "25.10",
}

// debianByOpenSSH is the Debian release that shipped each OpenSSH version,
// for banners without a +debNNuM security update suffix.
var debianByOpenSSH = map[string]string{
	"6.7p1": "8", "7.4p1": "9", "7.9p1": "10", "8.4p1": "11", "9.2p1": "12", "10.0p1": "13",
}

var debRelease = regexp.MustCompile(`deb(\d+)u\d+`)

// SSHPackage returns the distribution release and package version an
// OpenSSH banner names, so the service can be matched against the
// distribution's own advisories instead of upstream version ranges.
// distroID and versionID are os-release style ("ubuntu", "22.04").
func SSHPackage(banner string) (distroID, versionID, pkgVersion string, ok bool) {
	m := sshPackage.FindStringSubmatch(banner)
	if m == nil {
		return "", "", "", false
	}
	upstream, distro, rev := m[1], m[2], m[3]
	switch distro {
	case "Ubuntu":
		v, known := ubuntuByOpenSSH[upstream]
		if !known {
			return "", "", "", false
		}
		return "ubuntu", v, "1:" + upstream + "-" + rev, true
	default: // Debian and Raspbian share Debian's packages
		v := ""
		if d := debRelease.FindStringSubmatch(rev); d != nil {
			v = d[1]
		} else {
			v = debianByOpenSSH[upstream]
		}
		if v == "" {
			return "", "", "", false
		}
		return "debian", v, "1:" + upstream + "-" + rev, true
	}
}

var (
	iisVersion   = regexp.MustCompile(`(?mi)^Server:[ \t]*Microsoft-IIS/(\d+\.\d+)`)
	serverDistro = regexp.MustCompile(`(?mi)^Server:[^\r\n]*\((Ubuntu|Debian|CentOS|Red Hat|Red Hat Enterprise Linux|Fedora|AlmaLinux|Rocky Linux|Amazon Linux|SUSE|Win32|Win64|FreeBSD)\)`)
)

// iisWindows is the Windows release each IIS version ships with.
var iisWindows = map[string]string{
	"5.0": "Windows 2000", "5.1": "Windows XP", "6.0": "Windows Server 2003",
	"7.0": "Windows Server 2008", "7.5": "Windows Server 2008 R2", "8.0": "Windows Server 2012",
	"8.5": "Windows Server 2012 R2", "10.0": "Windows Server 2016 or later",
}

// OSFromBanner names the operating system a banner reveals, or "".
func OSFromBanner(banner string) string {
	if d, v, _, ok := SSHPackage(banner); ok {
		if d == "ubuntu" {
			return "Ubuntu " + v
		}
		return "Debian " + v
	}
	if strings.Contains(banner, "OpenSSH_for_Windows") {
		return "Windows"
	}
	if m := iisVersion.FindStringSubmatch(banner); m != nil {
		if w, ok := iisWindows[m[1]]; ok {
			return w
		}
		return "Windows"
	}
	if m := serverDistro.FindStringSubmatch(banner); m != nil {
		switch m[1] {
		case "Win32", "Win64":
			return "Windows"
		case "Red Hat Enterprise Linux":
			return "Red Hat"
		}
		return m[1]
	}
	return ""
}

// WindowsName names a Windows release from the version an NTLM or SMB
// answer gives (major.minor.build). Client and server releases share
// builds, so both are named where they do.
func WindowsName(major, minor, build int) string {
	switch {
	case major == 5 && minor == 0:
		return "Windows 2000"
	case major == 5 && minor == 1:
		return "Windows XP"
	case major == 5 && minor == 2:
		return "Windows Server 2003"
	case major == 6 && minor == 0:
		return "Windows Vista or Server 2008"
	case major == 6 && minor == 1:
		return "Windows 7 or Server 2008 R2"
	case major == 6 && minor == 2:
		return "Windows 8 or Server 2012"
	case major == 6 && minor == 3:
		return "Windows 8.1 or Server 2012 R2"
	case major == 10 && minor == 0:
		switch {
		case build == 14393:
			return "Windows 10 1607 or Server 2016"
		case build == 17763:
			return "Windows 10 1809 or Server 2019"
		case build == 20348:
			return "Windows Server 2022"
		case build == 26100:
			return "Windows 11 24H2 or Server 2025"
		case build >= 22000:
			return "Windows 11"
		case build >= 10240:
			return "Windows 10"
		}
	}
	return fmt.Sprintf("Windows %d.%d", major, minor)
}

// WindowsBuild formats a Windows version the way Inventory.WindowsBuild
// does, without the update revision a remote answer does not give.
func WindowsBuild(major, minor, build int) string {
	return strconv.Itoa(major) + "." + strconv.Itoa(minor) + "." + strconv.Itoa(build)
}
