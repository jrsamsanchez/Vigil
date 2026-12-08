Test fixtures, hand-written from each source's documented format and cut
down to the fields Vigil reads. They are not real feed data: scores, dates
and versions are illustrative.

- nvd-full.json, nvd-incremental.json: NVD CVE API 2.0 answers.
- kev.json: CISA KEV catalog.
- epss.csv: FIRST EPSS daily scores (served gzipped by the tests).
- osv.json: OSV advisories, by bulk download (the tests zip each list).
- msrc/: MSRC CVRF API v3.0 (updates list and two monthly documents);
  also used as an offline folder.
