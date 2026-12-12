# AISL policy versions

These JSON files are the Git-versioned policy source. Changes must use the policy lifecycle
(DRAFT → REVIEW → VALIDATE → APPROVE → PUBLISH → MONITOR → ROLLBACK), code review, policy
regression tests, and an AASF-authorized administrator. Never edit a published version in place;
create a new semantic version. Environment-specific PostgreSQL rows point to the exact Git file
and SHA-256 checksum. No AASF authorization policy belongs in this directory.

The classifier choice remains intentionally unselected until licence, dataset, accuracy, FP/FN,
latency, resource, and update evidence are supplied and reviewed.
