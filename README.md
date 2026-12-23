# ShadowPath

ShadowPath is a command-line tool that builds one directed attack graph out of things that are normally reviewed separately: firewall ACLs, reused credentials, SSH keys, database roles and Kerberos delegation. It then works out how an attacker could move from the exposed entry points (vendor VPN, DMZ web app, help desk workstation) to the crown jewels (core PostgreSQL database, domain controller, backup vault), and which few edges are worth removing first.

C++17, standard library only. The JSON reader is built in, so there is nothing to install besides a compiler.

## Why

In most environments the firewall team reviews ACLs, the identity team reviews AD and service accounts, and the DBA reviews database roles. Each review can look acceptable on its own. The risk shows up when they are chained: a stale vendor ACL reaches a legacy jump host, a deploy key on that jump host reaches the CI runner, and a service account stored in the pipeline reaches the domain. No single review sees that path.

ShadowPath puts those relationships in one graph and answers four questions:

1. **Shortest kill-chains.** Dijkstra from every entry point to every crown jewel, where the edge weight is the attacker cost of that hop (a stale rule or reused password is cheaper than a patched, monitored control). Each chain is printed with its hop count, total cost and MITRE ATT&CK technique IDs.
2. **Blast radius.** For every node, what becomes reachable if that node is compromised: crown jewels, other critical assets and total assets, plus how many entry-to-crown attack paths pass through it. The score is normalised to 0-100.
3. **Shadow-trust violations.** Attack paths that climb from a lower trust zone into a higher one through at least one intermediate hop, using implicit trust such as stale ACLs, reused credentials, SSH keys or Kerberos delegation.
4. **Minimum-cut choke points.** The exact minimum edge cut between all entry points and all crown jewels, computed with max-flow (Edmonds-Karp). A greedy pass then ranks the choke points by how many remaining attack paths each one carries, and the graph is re-checked afterwards to confirm that no crown jewel is still reachable.

## Build

```bash
make
```

This runs `g++ -O3 -std=c++17 -Wall -Wextra -Wpedantic`.

## Usage

```bash
./shadowpath --input samples/enterprise_topology.json --remediate
```

| Option | Description |
| --- | --- |
| `--input, -i <file>` | Topology file in JSON |
| `--entry <node>` | Analyse a single entry point (default: nodes with `"entry": true`) |
| `--crown <a,b,...>` | Crown jewels to protect (default: nodes with `"crown_jewel": true`) |
| `--remediate` | Show the minimum-cut remediation choke points |
| `--json` | Print the full analysis as JSON (includes every shadow-trust path) |
| `--no-color` | Disable ANSI colours (`NO_COLOR` is respected too) |
| `--version` | Print version |

Exit codes: 0 on success, 1 on input errors, 2 on command-line errors.

## Topology format

```json
{
  "name": "acme-enterprise-lab",
  "zones": { "vendor": 1, "dmz": 2, "corp": 3, "mgmt": 6, "data": 8 },
  "nodes": [
    { "id": "vendor-vpn", "zone": "vendor", "entry": true },
    { "id": "core-pg-db", "zone": "data", "crown_jewel": true }
  ],
  "edges": [
    { "id": "FW-101", "from": "vendor-vpn", "to": "legacy-jump",
      "type": "FIREWALL_ACL", "weight": 2.0, "mitre": "T1133", "stale": true }
  ]
}
```

- `zones` maps each zone to a trust level. A higher number means more trusted. It is optional; without it the shadow-trust check is skipped.
- Edge `type` is one of `FIREWALL_ACL`, `CREDENTIAL_REUSE`, `SSH_KEY`, `DB_ROLE`, `KERBEROS_DELEGATION`.
- Edge `weight` is the attacker cost of the hop and must be positive. Default is 1.0.
- `"stale": true` marks rules or credentials that should have been removed.

The sample in `samples/enterprise_topology.json` is a fictional 14-node, 19-edge enterprise. `samples/hardened_topology.json` is the same environment after the choke points are removed.

## Sample output

```
$ ./shadowpath --input samples/enterprise_topology.json --remediate
===============================================================================
  ShadowPath v1.0.0  |  Attack Graph Correlation & Min-Cut Remediation Engine
===============================================================================
  Topology     : acme-enterprise-lab  (14 nodes, 19 trust edges)
  Entry points : vendor-vpn, dmz-web, helpdesk-ws
  Crown jewels : core-pg-db, dc01, backup-vault
  Attack paths : 19 simple paths from entry points to crown jewels

[1] Shortest Kill-Chains (Dijkstra, lowest attacker cost)
---------------------------------------------------------
  #  KILL-CHAIN                                                               HOPS    COST  MITRE ATT&CK
  1  helpdesk-ws -> legacy-jump -> ci-runner -> dc01                             3     6.0  T1078.002 T1021.004 T1552.001
  ...
  7  vendor-vpn -> legacy-jump -> ci-runner -> internal-api -> core-pg-db        4     8.0  T1133 T1021.004 T1078
  No path for 2 pair(s): dmz-web -> dc01, dmz-web -> backup-vault

[2] Blast-Radius Score (assets reachable if the node is compromised)
--------------------------------------------------------------------
  NODE            ZONE        CROWNS  CRITICAL  ASSETS  PATHS   SCORE  LEVEL
  helpdesk-ws     corp             3         1      12      9    46.0  CRITICAL
  vendor-vpn      vendor           3         1      11      8    45.0  CRITICAL
  legacy-jump     mgmt             3         1       9     14    43.0  CRITICAL
  ...

[3] Shadow-Trust Violations (transitive trust across zones)
-----------------------------------------------------------
  [SHADOW] #1  vendor-vpn -> legacy-jump -> ci-runner -> dc01 -> core-pg-db
           zones: vendor > mgmt > devops > identity > data   enters trusted zone at: legacy-jump
           implicit trust via: FW-101 FIREWALL_ACL (stale), SK-301 SSH_KEY, CR-310 CREDENTIAL_REUSE (stale), KD-360 KERBEROS_DELEGATION
  ...
  19 shadow-trust paths found (top 6 shown, use --json for the full list)

[4] Minimum-Cut Remediation Choke Points
----------------------------------------
  Exact min edge cut (max-flow / Edmonds-Karp): 3 edges must be removed to isolate every crown jewel

  #  EDGE    RELATION                             TYPE                  PATHS HIT  CUMULATIVE CUT
  1  SK-301  legacy-jump -> ci-runner             SSH_KEY               8 (42.1%)           42.1%
  2  CR-320  app-srv-01 -> internal-api           CREDENTIAL_REUSE      6 (54.5%)           73.7%
  3  CR-371  backup-agent -> backup-vault         CREDENTIAL_REUSE     5 (100.0%)          100.0%

  Attack paths before remediation : 19
  Attack paths after remediation  : 0
  Result: removing 3 edges cuts 100.0% of attack paths to crown jewels (matches the exact min-cut)
```

On this sample, removing three edges (one deploy key, one reused credential and one backup credential) removes all 19 paths to the crown jewels, and three is also the proven minimum.

## Tests

```bash
make test
```

The test script rebuilds the tool, checks `--version`, kill-chain discovery, the `--entry`/`--crown` filters, JSON output with `python3 -m json.tool`, that `--remediate` cuts 100% of paths on the sample, that the hardened topology reports 0 paths, and the error exit codes.

## Limitations

- Path counts come from enumerating simple paths, which is capped at 200,000 paths. This is fine for audit-sized graphs but not meant for graphs with millions of paths.
- The min-cut treats every edge the same. It finds the smallest number of edges, not the cheapest change in operational terms.
- The result is only as good as the topology you feed it. Missing trust relationships mean missing paths.

## Author

Naif Nasser Aldossari ([github.com/naif90A](https://github.com/naif90A))
