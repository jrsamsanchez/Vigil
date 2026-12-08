// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"fmt"
	"strconv"
	"strings"
)

// TopPorts is a curated list of commonly exposed TCP service ports: the
// most common first, then the ports of products Vigil fingerprints or
// checks (such as AJP 8009, Intel AMT 16992 and Cisco Smart Install 4786).
// Industrial control ports (Modbus 502, S7 102, DNP3 20000, EtherNet/IP
// 44818) are left out on purpose: those devices can fail on unexpected
// traffic, so scan them only when you list them yourself.
var TopPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 179, 389, 443, 445, 465,
	514, 515, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1080, 1194, 1433, 1521, 1723,
	1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 3000, 3128, 3268, 3306, 3389, 3690, 4443,
	4848, 5000, 5060, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001, 7443, 8000, 8008,
	8080, 8081, 8086, 8088, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9443, 10000,
	10250, 11211, 15672, 27017, 50000, 512, 513, 1099, 2380, 3260, 4369, 4786, 5001, 5222,
	5555, 5666, 5800, 5901, 5938, 5984, 6000, 7002, 7071, 7474, 7547, 8001, 8009, 8010, 8042,
	8069, 8083, 8089, 8090, 8161, 8180, 8181, 8200, 8291, 8834, 8880, 8983, 9001, 9043, 9080,
	9100, 9418, 9990, 10050, 10051, 10255, 10443, 16992, 16993, 28017, 47001, 50070, 61616,
}

// ParsePorts reads "top" (TopPorts) or a list such as 22,80,8000-8100.
func ParsePorts(s string) ([]int, error) {
	if s == "top" || s == "" {
		return TopPorts, nil
	}
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 1 || a > 65535 {
			return nil, fmt.Errorf("bad port %q", part)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a || b > 65535 {
				return nil, fmt.Errorf("bad port range %q", part)
			}
		}
		for p := a; p <= b; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}
