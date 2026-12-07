-- Per-domain proxy hardening: rate limit, IP allow/deny rules and header
-- rules, as a JSON RoutePolicy (validated by the control plane and again by
-- the proxy before a routing table is activated).
ALTER TABLE domains ADD COLUMN policy TEXT NOT NULL DEFAULT '{}';
