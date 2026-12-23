// ShadowPath - attack graph correlation, blast radius and min-cut remediation analysis
// Author: Naif Nasser Aldossari (github.com/naif90A)
// C++17, standard library only.

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <queue>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char* kVersion = "1.0.0";
constexpr double kInf = std::numeric_limits<double>::infinity();
const std::size_t kPathEnumCap = 200000;
const std::size_t kShadowShown = 6;

// ---------------------------------------------------------------------------
// Minimal JSON reader (objects, arrays, strings, numbers, booleans, null)
// ---------------------------------------------------------------------------

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool b = false;
    double num = 0;
    std::string str;
    std::vector<Json> arr;
    std::vector<std::pair<std::string, Json>> obj;

    const Json* get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& kv : obj)
            if (kv.first == key) return &kv.second;
        return nullptr;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : s_(text) {}

    Json parse() {
        skipWs();
        Json v = parseValue(0);
        skipWs();
        if (pos_ != s_.size()) fail("unexpected trailing data");
        return v;
    }

private:
    const std::string& s_;
    std::size_t pos_ = 0;

    [[noreturn]] void fail(const std::string& msg) const {
        std::size_t line = 1, col = 1;
        for (std::size_t i = 0; i < pos_ && i < s_.size(); ++i) {
            if (s_[i] == '\n') { ++line; col = 1; } else { ++col; }
        }
        throw std::runtime_error("JSON parse error at line " + std::to_string(line) +
                                 ", column " + std::to_string(col) + ": " + msg);
    }

    void skipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' ||
                                    s_[pos_] == '\n' || s_[pos_] == '\r'))
            ++pos_;
    }

    char peek() const {
        if (pos_ >= s_.size()) fail("unexpected end of input");
        return s_[pos_];
    }

    bool consume(const char* lit) {
        std::size_t n = std::char_traits<char>::length(lit);
        if (s_.compare(pos_, n, lit) == 0) { pos_ += n; return true; }
        return false;
    }

    Json parseValue(int depth) {
        if (depth > 64) fail("nesting too deep");
        char c = peek();
        Json v;
        if (c == '{') return parseObject(depth);
        if (c == '[') return parseArray(depth);
        if (c == '"') { v.type = Json::Type::String; v.str = parseString(); return v; }
        if (consume("true"))  { v.type = Json::Type::Bool; v.b = true;  return v; }
        if (consume("false")) { v.type = Json::Type::Bool; v.b = false; return v; }
        if (consume("null"))  { v.type = Json::Type::Null; return v; }
        return parseNumber();
    }

    Json parseObject(int depth) {
        Json v; v.type = Json::Type::Object;
        ++pos_;
        skipWs();
        if (peek() == '}') { ++pos_; return v; }
        while (true) {
            skipWs();
            if (peek() != '"') fail("expected object key");
            std::string key = parseString();
            skipWs();
            if (peek() != ':') fail("expected ':'");
            ++pos_;
            skipWs();
            v.obj.emplace_back(std::move(key), parseValue(depth + 1));
            skipWs();
            char c = peek();
            if (c == ',') { ++pos_; continue; }
            if (c == '}') { ++pos_; break; }
            fail("expected ',' or '}'");
        }
        return v;
    }

    Json parseArray(int depth) {
        Json v; v.type = Json::Type::Array;
        ++pos_;
        skipWs();
        if (peek() == ']') { ++pos_; return v; }
        while (true) {
            skipWs();
            v.arr.push_back(parseValue(depth + 1));
            skipWs();
            char c = peek();
            if (c == ',') { ++pos_; continue; }
            if (c == ']') { ++pos_; break; }
            fail("expected ',' or ']'");
        }
        return v;
    }

    static void appendUtf8(std::string& out, std::uint32_t cp) {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    std::uint32_t parseHex4() {
        if (pos_ + 4 > s_.size()) fail("bad \\u escape");
        std::uint32_t cp = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            cp <<= 4;
            if (c >= '0' && c <= '9') cp |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') cp |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') cp |= static_cast<std::uint32_t>(c - 'A' + 10);
            else fail("bad \\u escape");
        }
        return cp;
    }

    std::string parseString() {
        ++pos_;
        std::string out;
        while (true) {
            if (pos_ >= s_.size()) fail("unterminated string");
            char c = s_[pos_++];
            if (c == '"') break;
            if (static_cast<unsigned char>(c) < 0x20) fail("control character in string");
            if (c != '\\') { out.push_back(c); continue; }
            if (pos_ >= s_.size()) fail("unterminated escape");
            char e = s_[pos_++];
            switch (e) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    std::uint32_t cp = parseHex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 1 < s_.size() &&
                        s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        std::uint32_t lo = parseHex4();
                        if (lo >= 0xDC00 && lo <= 0xDFFF)
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        else
                            cp = 0xFFFD;
                    }
                    appendUtf8(out, cp);
                    break;
                }
                default: fail("invalid escape");
            }
        }
        return out;
    }

    Json parseNumber() {
        std::size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && ((s_[pos_] >= '0' && s_[pos_] <= '9') || s_[pos_] == '.' ||
                                    s_[pos_] == 'e' || s_[pos_] == 'E' || s_[pos_] == '+' ||
                                    s_[pos_] == '-'))
            ++pos_;
        if (start == pos_) fail("unexpected character");
        Json v; v.type = Json::Type::Number;
        try {
            std::size_t used = 0;
            std::string tok = s_.substr(start, pos_ - start);
            v.num = std::stod(tok, &used);
            if (used != tok.size()) fail("invalid number");
        } catch (const std::invalid_argument&) {
            fail("invalid number");
        } catch (const std::out_of_range&) {
            fail("number out of range");
        }
        return v;
    }
};

std::string jsonEscape(const std::string& in) {
    std::string out;
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    std::ostringstream os;
                    os << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                    out += os.str();
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Topology model
// ---------------------------------------------------------------------------

struct Node {
    std::string id, label, zone;
    bool entry = false;
    bool crown = false;
    bool critical = false;
};

struct Edge {
    std::string id, type, mitre, note;
    int from = -1, to = -1;
    double weight = 1.0;
    bool stale = false;
};

struct Topology {
    std::string name;
    std::map<std::string, int> zoneTrust;
    bool hasZones = false;
    std::vector<Node> nodes;
    std::vector<Edge> edges;
    std::unordered_map<std::string, int> index;
    std::vector<std::vector<int>> out;   // edge indices leaving each node
};

std::string requireString(const Json& o, const char* key, const std::string& ctx) {
    const Json* v = o.get(key);
    if (!v || v->type != Json::Type::String || v->str.empty())
        throw std::runtime_error(ctx + ": missing or invalid '" + key + "'");
    return v->str;
}

std::string optionalString(const Json& o, const char* key, const std::string& def = "") {
    const Json* v = o.get(key);
    return (v && v->type == Json::Type::String) ? v->str : def;
}

bool optionalBool(const Json& o, const char* key) {
    const Json* v = o.get(key);
    if (!v) return false;
    if (v->type != Json::Type::Bool)
        throw std::runtime_error(std::string("'") + key + "' must be true or false");
    return v->b;
}

Topology loadTopology(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open input file: " + path);
    std::stringstream buf;
    buf << in.rdbuf();
    std::string text = buf.str();
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF)
        text.erase(0, 3);

    Json root = JsonParser(text).parse();
    if (root.type != Json::Type::Object) throw std::runtime_error("topology root must be an object");

    Topology t;
    t.name = optionalString(root, "name", path);

    if (const Json* z = root.get("zones")) {
        if (z->type != Json::Type::Object) throw std::runtime_error("'zones' must be an object");
        for (const auto& kv : z->obj) {
            if (kv.second.type != Json::Type::Number)
                throw std::runtime_error("zone trust level must be a number: " + kv.first);
            t.zoneTrust[kv.first] = static_cast<int>(kv.second.num);
        }
        t.hasZones = !t.zoneTrust.empty();
    }

    const Json* nodes = root.get("nodes");
    if (!nodes || nodes->type != Json::Type::Array || nodes->arr.empty())
        throw std::runtime_error("'nodes' must be a non-empty array");
    for (const Json& n : nodes->arr) {
        if (n.type != Json::Type::Object) throw std::runtime_error("each node must be an object");
        Node node;
        node.id = requireString(n, "id", "node");
        if (t.index.count(node.id)) throw std::runtime_error("duplicate node id: " + node.id);
        node.label = optionalString(n, "label", node.id);
        node.zone = optionalString(n, "zone", "unknown");
        node.entry = optionalBool(n, "entry");
        node.crown = optionalBool(n, "crown_jewel");
        node.critical = optionalBool(n, "critical") || node.crown;
        if (t.hasZones && !t.zoneTrust.count(node.zone))
            throw std::runtime_error("node " + node.id + " is in undeclared zone '" + node.zone + "'");
        t.index[node.id] = static_cast<int>(t.nodes.size());
        t.nodes.push_back(std::move(node));
    }

    const Json* edges = root.get("edges");
    if (!edges || edges->type != Json::Type::Array)
        throw std::runtime_error("'edges' must be an array");
    std::set<std::string> edgeIds;
    int autoId = 0;
    for (const Json& e : edges->arr) {
        if (e.type != Json::Type::Object) throw std::runtime_error("each edge must be an object");
        Edge edge;
        std::string from = requireString(e, "from", "edge");
        std::string to = requireString(e, "to", "edge");
        edge.id = optionalString(e, "id");
        if (edge.id.empty()) {
            do { edge.id = "E-" + std::to_string(++autoId); } while (edgeIds.count(edge.id));
        }
        if (!edgeIds.insert(edge.id).second) throw std::runtime_error("duplicate edge id: " + edge.id);
        auto fi = t.index.find(from), ti = t.index.find(to);
        if (fi == t.index.end()) throw std::runtime_error("edge " + edge.id + " references unknown node '" + from + "'");
        if (ti == t.index.end()) throw std::runtime_error("edge " + edge.id + " references unknown node '" + to + "'");
        if (fi->second == ti->second) throw std::runtime_error("edge " + edge.id + " is a self-loop");
        edge.from = fi->second;
        edge.to = ti->second;
        edge.type = optionalString(e, "type", "UNKNOWN");
        edge.mitre = optionalString(e, "mitre", "-");
        edge.note = optionalString(e, "note");
        edge.stale = optionalBool(e, "stale");
        if (const Json* w = e.get("weight")) {
            if (w->type != Json::Type::Number) throw std::runtime_error("edge " + edge.id + ": weight must be a number");
            edge.weight = w->num;
        }
        if (!(edge.weight > 0) || !std::isfinite(edge.weight))
            throw std::runtime_error("edge " + edge.id + ": weight must be a positive finite number");
        t.edges.push_back(std::move(edge));
    }
    t.out.assign(t.nodes.size(), {});
    for (std::size_t i = 0; i < t.edges.size(); ++i) t.out[t.edges[i].from].push_back(static_cast<int>(i));
    return t;
}

// ---------------------------------------------------------------------------
// Graph algorithms
// ---------------------------------------------------------------------------

struct Graph {
    const Topology& t;
    std::vector<char> removedEdge;
    std::vector<std::vector<int>> in;   // edge indices entering each node

    explicit Graph(const Topology& topo) : t(topo), removedEdge(topo.edges.size(), 0) {
        in.assign(t.nodes.size(), {});
        for (std::size_t i = 0; i < t.edges.size(); ++i) in[t.edges[i].to].push_back(static_cast<int>(i));
    }

    bool active(int e) const { return !removedEdge[static_cast<std::size_t>(e)]; }

    // Nodes reachable from any source (sources included).
    std::vector<char> forward(const std::vector<int>& sources) const {
        std::vector<char> seen(t.nodes.size(), 0);
        std::queue<int> q;
        for (int s : sources) if (!seen[s]) { seen[s] = 1; q.push(s); }
        while (!q.empty()) {
            int u = q.front(); q.pop();
            for (int e : t.out[u]) {
                int v = t.edges[e].to;
                if (active(e) && !seen[v]) { seen[v] = 1; q.push(v); }
            }
        }
        return seen;
    }

    // Nodes that can reach any target (targets included).
    std::vector<char> backward(const std::vector<int>& targets) const {
        std::vector<char> seen(t.nodes.size(), 0);
        std::queue<int> q;
        for (int s : targets) if (!seen[s]) { seen[s] = 1; q.push(s); }
        while (!q.empty()) {
            int u = q.front(); q.pop();
            for (int e : in[u]) {
                int v = t.edges[e].from;
                if (active(e) && !seen[v]) { seen[v] = 1; q.push(v); }
            }
        }
        return seen;
    }
};

// Enumerates simple paths. Edge paths between entries and crowns feed the blast
// radius path counts; node paths are used for shadow-trust detection.
struct PathEnum {
    const Graph& g;
    std::vector<char> onPath;
    std::vector<int> edgeStack;
    std::vector<int> nodeStack;
    std::vector<char> isTarget;
    std::vector<std::vector<int>> edgePaths;
    std::vector<std::vector<int>> nodePaths;
    bool wantNodes = false;
    bool capped = false;

    PathEnum(const Graph& graph, const std::vector<int>& targets, bool nodes)
        : g(graph), onPath(graph.t.nodes.size(), 0), isTarget(graph.t.nodes.size(), 0), wantNodes(nodes) {
        for (int tnode : targets) isTarget[tnode] = 1;
    }

    void dfs(int u) {
        if (capped) return;
        if (isTarget[u] && !edgeStack.empty()) {
            edgePaths.push_back(edgeStack);
            if (wantNodes) nodePaths.push_back(nodeStack);
            if (edgePaths.size() >= kPathEnumCap) { capped = true; return; }
        }
        for (int e : g.t.out[u]) {
            int v = g.t.edges[e].to;
            if (!g.active(e) || onPath[v]) continue;
            onPath[v] = 1;
            edgeStack.push_back(e);
            if (wantNodes) nodeStack.push_back(v);
            dfs(v);
            if (wantNodes) nodeStack.pop_back();
            edgeStack.pop_back();
            onPath[v] = 0;
            if (capped) return;
        }
    }

    void run(const std::vector<int>& sources) {
        for (int s : sources) {
            std::fill(onPath.begin(), onPath.end(), 0);
            onPath[s] = 1;
            nodeStack.assign(1, s);
            dfs(s);
        }
    }
};

struct DijkstraResult {
    std::vector<double> dist;
    std::vector<int> prevEdge;
};

DijkstraResult dijkstra(const Graph& g, int src) {
    const std::size_t n = g.t.nodes.size();
    DijkstraResult r{std::vector<double>(n, kInf), std::vector<int>(n, -1)};
    using Item = std::pair<double, int>;
    std::priority_queue<Item, std::vector<Item>, std::greater<Item>> pq;
    r.dist[src] = 0;
    pq.push({0, src});
    while (!pq.empty()) {
        auto [d, u] = pq.top(); pq.pop();
        if (d > r.dist[u]) continue;
        for (int e : g.t.out[u]) {
            if (!g.active(e)) continue;
            int v = g.t.edges[e].to;
            double nd = d + g.t.edges[e].weight;
            if (nd < r.dist[v]) {
                r.dist[v] = nd;
                r.prevEdge[v] = e;
                pq.push({nd, v});
            }
        }
    }
    return r;
}

// Edmonds-Karp max flow on the residual graph.
class MaxFlow {
public:
    struct Arc { int to, rev; long long cap; int edge; };  // edge = topology edge index, -1 for auxiliary arcs

    explicit MaxFlow(int n) : adj_(n) {}

    void addArc(int u, int v, long long cap, int edge) {
        adj_[u].push_back({v, static_cast<int>(adj_[v].size()), cap, edge});
        adj_[v].push_back({u, static_cast<int>(adj_[u].size()) - 1, 0, -1});
    }

    long long run(int s, int t) {
        long long flow = 0;
        const int n = static_cast<int>(adj_.size());
        while (true) {
            std::vector<int> pu(n, -1), pa(n, -1);
            std::queue<int> q;
            q.push(s);
            pu[s] = s;
            while (!q.empty() && pu[t] == -1) {
                int u = q.front(); q.pop();
                for (int i = 0; i < static_cast<int>(adj_[u].size()); ++i) {
                    const Arc& a = adj_[u][i];
                    if (a.cap > 0 && pu[a.to] == -1) {
                        pu[a.to] = u; pa[a.to] = i;
                        q.push(a.to);
                    }
                }
            }
            if (pu[t] == -1) break;
            long long aug = std::numeric_limits<long long>::max();
            for (int v = t; v != s; v = pu[v]) aug = std::min(aug, adj_[pu[v]][pa[v]].cap);
            for (int v = t; v != s; v = pu[v]) {
                Arc& a = adj_[pu[v]][pa[v]];
                a.cap -= aug;
                adj_[v][a.rev].cap += aug;
            }
            flow += aug;
        }
        return flow;
    }

    std::vector<char> residualReachable(int s) const {
        std::vector<char> seen(adj_.size(), 0);
        std::queue<int> q;
        seen[s] = 1; q.push(s);
        while (!q.empty()) {
            int u = q.front(); q.pop();
            for (const Arc& a : adj_[u])
                if (a.cap > 0 && !seen[a.to]) { seen[a.to] = 1; q.push(a.to); }
        }
        return seen;
    }

    const std::vector<std::vector<Arc>>& adj() const { return adj_; }

private:
    std::vector<std::vector<Arc>> adj_;
};

// ---------------------------------------------------------------------------
// Analysis results
// ---------------------------------------------------------------------------

struct KillChain {
    int entry, crown;
    std::vector<int> edges;   // edge indices in order
    std::vector<int> nodes;   // node indices in order
    double cost;
};

struct BlastRow {
    int node;
    int crowns = 0, critical = 0, total = 0;
    long long paths = 0;
    double score = 0;
};

struct ShadowTrust {
    std::vector<int> nodes;
    std::vector<int> edges;
    std::vector<int> enabling;   // indices into edges: stale / credential / key / delegation
    int crossedInto = -1;        // first node where the path enters a higher trust zone
};

struct ChokePoint {
    int edge;
    long long pathsHit = 0;
    double pathsHitPct = 0;
    std::size_t remainingAfter = 0;
    double cumulativeCutPct = 0;
};

struct Remediation {
    long long minCut = 0;
    std::vector<ChokePoint> picks;
    std::size_t pathsBefore = 0;
    std::size_t pathsAfter = 0;
    bool verified = false;
    bool greedyOptimal = false;
};

struct Analysis {
    std::vector<int> entries, crowns;
    std::vector<KillChain> chains;          // reachable pairs only
    std::vector<std::pair<int, int>> unreachable;
    std::vector<BlastRow> blast;
    std::vector<ShadowTrust> shadow;
    Remediation rem;
    std::size_t totalPaths = 0;
    bool pathCapHit = false;
};

bool isEnablingType(const Edge& e) {
    return e.stale || e.type == "CREDENTIAL_REUSE" || e.type == "SSH_KEY" || e.type == "KERBEROS_DELEGATION";
}

std::vector<KillChain> shortestChains(const Graph& g, const std::vector<int>& entries,
                                      const std::vector<int>& crowns,
                                      std::vector<std::pair<int, int>>& unreachable) {
    std::vector<KillChain> out;
    for (int s : entries) {
        DijkstraResult d = dijkstra(g, s);
        for (int c : crowns) {
            if (s == c) continue;
            if (d.dist[c] == kInf) { unreachable.push_back({s, c}); continue; }
            KillChain kc;
            kc.entry = s; kc.crown = c; kc.cost = d.dist[c];
            for (int v = c; v != s;) {
                int e = d.prevEdge[v];
                kc.edges.push_back(e);
                v = g.t.edges[e].from;
            }
            std::reverse(kc.edges.begin(), kc.edges.end());
            kc.nodes.push_back(s);
            for (int e : kc.edges) kc.nodes.push_back(g.t.edges[e].to);
            out.push_back(std::move(kc));
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const KillChain& a, const KillChain& b) {
        if (a.cost != b.cost) return a.cost < b.cost;
        return a.edges.size() < b.edges.size();
    });
    return out;
}

Analysis analyze(const Topology& t, std::vector<int> entries, std::vector<int> crowns) {
    Analysis a;
    a.entries = std::move(entries);
    a.crowns = std::move(crowns);
    Graph g(t);

    a.chains = shortestChains(g, a.entries, a.crowns, a.unreachable);

    // Simple attack paths from entries to crowns (baseline).
    PathEnum pe(g, a.crowns, true);
    pe.run(a.entries);
    a.pathCapHit = pe.capped;
    a.totalPaths = pe.edgePaths.size();

    std::vector<long long> edgeUse(t.edges.size(), 0);
    for (const auto& p : pe.edgePaths)
        for (int e : p) ++edgeUse[e];

    // Blast radius for every node.
    const double maxScore = 10.0 * a.crowns.size() + 4.0 * t.nodes.size() + t.nodes.size();
    std::vector<char> isCrown(t.nodes.size(), 0);
    for (int c : a.crowns) isCrown[c] = 1;
    for (std::size_t n = 0; n < t.nodes.size(); ++n) {
        BlastRow row;
        row.node = static_cast<int>(n);
        auto reach = g.forward({static_cast<int>(n)});
        for (std::size_t v = 0; v < t.nodes.size(); ++v) {
            if (!reach[v]) continue;
            ++row.total;
            if (isCrown[v]) ++row.crowns;
            else if (t.nodes[v].critical) ++row.critical;
        }
        for (std::size_t i = 0; i < pe.edgePaths.size(); ++i) {
            const auto& np = pe.nodePaths[i];
            if (std::find(np.begin(), np.end(), static_cast<int>(n)) != np.end()) ++row.paths;
        }
        row.score = maxScore > 0 ? 100.0 * (10.0 * row.crowns + 4.0 * row.critical + row.total) / maxScore : 0;
        a.blast.push_back(row);
    }
    std::stable_sort(a.blast.begin(), a.blast.end(), [](const BlastRow& x, const BlastRow& y) {
        if (x.score != y.score) return x.score > y.score;
        return x.paths > y.paths;
    });

    // Shadow-trust: attack paths from an entry that climb into a more trusted zone
    // and rely on implicit trust (stale rules, reused credentials, keys, delegation).
    if (t.hasZones) {
        std::set<std::vector<int>> seenPaths;
        for (const auto& np : pe.nodePaths) {
            int crossed = -1;
            for (std::size_t i = 0; i + 1 < np.size(); ++i) {
                int zf = t.zoneTrust.at(t.nodes[np[i]].zone);
                int zt = t.zoneTrust.at(t.nodes[np[i + 1]].zone);
                if (zt > zf && crossed == -1) crossed = np[i + 1];
            }
            if (crossed == -1 || np.size() < 3) continue;   // needs at least one intermediate hop
            if (!seenPaths.insert(np).second) continue;
            ShadowTrust st;
            st.nodes = np;
            st.crossedInto = crossed;
            for (std::size_t i = 0; i + 1 < np.size(); ++i) {
                for (int e : t.out[np[i]]) {
                    if (t.edges[e].to == np[i + 1]) {
                        st.edges.push_back(e);
                        if (isEnablingType(t.edges[e])) st.enabling.push_back(static_cast<int>(st.edges.size()) - 1);
                        break;
                    }
                }
            }
            if (st.enabling.empty()) continue;
            a.shadow.push_back(std::move(st));
        }
        std::stable_sort(a.shadow.begin(), a.shadow.end(), [](const ShadowTrust& x, const ShadowTrust& y) {
            if (x.enabling.size() != y.enabling.size()) return x.enabling.size() > y.enabling.size();
            return x.nodes.size() < y.nodes.size();
        });
    }

    // Exact minimum edge cut (unit capacities) via max flow with a super source / sink.
    Remediation& r = a.rem;
    r.pathsBefore = a.totalPaths;
    const int n = static_cast<int>(t.nodes.size());
    const int S = n, T = n + 1;
    const long long kBig = 1LL << 40;
    MaxFlow mf(n + 2);
    for (std::size_t i = 0; i < t.edges.size(); ++i)
        mf.addArc(t.edges[i].from, t.edges[i].to, 1, static_cast<int>(i));
    for (int s : a.entries) mf.addArc(S, s, kBig, -1);
    for (int c : a.crowns) mf.addArc(c, T, kBig, -1);
    r.minCut = mf.run(S, T);

    // Greedy choke-point selection: repeatedly take the edge that lies on most of the
    // remaining attack paths, recompute, and stop when no entry can reach a crown.
    std::vector<char> isEntry(t.nodes.size(), 0);
    for (int s : a.entries) isEntry[s] = 1;
    while (true) {
        auto fwd = g.forward(a.entries);
        auto bwd = g.backward(a.crowns);
        bool connected = false;
        for (int c : a.crowns) if (fwd[c] && !isEntry[c]) connected = true;
        if (!connected) break;

        PathEnum cur(g, a.crowns, false);
        cur.run(a.entries);
        std::vector<long long> use(t.edges.size(), 0);
        for (const auto& p : cur.edgePaths)
            for (int e : p) ++use[e];

        int best = -1;
        for (std::size_t e = 0; e < t.edges.size(); ++e) {
            if (!g.active(static_cast<int>(e))) continue;
            // Only edges that sit on a live entry -> crown route are candidates.
            if (!(fwd[t.edges[e].from] && bwd[t.edges[e].to])) continue;
            if (best == -1) { best = static_cast<int>(e); continue; }
            const Edge& ce = t.edges[e];
            const Edge& be = t.edges[best];
            if (use[e] != use[best]) { if (use[e] > use[best]) best = static_cast<int>(e); continue; }
            if (ce.stale != be.stale) { if (ce.stale) best = static_cast<int>(e); continue; }
            if (ce.weight != be.weight) { if (ce.weight < be.weight) best = static_cast<int>(e); continue; }
            if (ce.id < be.id) best = static_cast<int>(e);
        }
        if (best == -1) break;
        g.removedEdge[best] = 1;

        PathEnum after(g, a.crowns, false);
        after.run(a.entries);
        ChokePoint cp;
        cp.edge = best;
        cp.pathsHit = use[best];
        cp.pathsHitPct = cur.edgePaths.empty() ? 0 : 100.0 * use[best] / cur.edgePaths.size();
        cp.remainingAfter = after.edgePaths.size();
        cp.cumulativeCutPct = a.totalPaths == 0 ? 100.0 : 100.0 * (a.totalPaths - after.edgePaths.size()) / a.totalPaths;
        r.picks.push_back(cp);
        r.pathsAfter = after.edgePaths.size();
    }
    {
        auto fwd = g.forward(a.entries);
        r.verified = true;
        for (int c : a.crowns) if (fwd[c] && !isEntry[c]) r.verified = false;
    }
    r.greedyOptimal = static_cast<long long>(r.picks.size()) == r.minCut;
    return a;
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

struct Palette {
    bool on;
    const char* operator()(const char* code) const { return on ? code : ""; }
};
constexpr const char* RESET = "\033[0m";
constexpr const char* BOLD = "\033[1m";
constexpr const char* DIM = "\033[2m";
constexpr const char* RED = "\033[91m";
constexpr const char* GREEN = "\033[92m";
constexpr const char* YELLOW = "\033[93m";
constexpr const char* BLUE = "\033[94m";
constexpr const char* CYAN = "\033[96m";
constexpr const char* WHITE = "\033[97m";
constexpr const char* ORANGE = "\033[38;5;208m";

std::string fmt1(double v) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(1) << v;
    return os.str();
}

std::string pad(const std::string& s, std::size_t w, bool right = false) {
    if (s.size() >= w) return s;
    std::string fill(w - s.size(), ' ');
    return right ? fill + s : s + fill;
}

std::string joinNodes(const Topology& t, const std::vector<int>& nodes, const std::string& sep) {
    std::string out;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        if (i) out += sep;
        out += t.nodes[nodes[i]].id;
    }
    return out;
}

std::string nodePathColored(const Topology& t, const std::vector<int>& nodes, const Palette& P) {
    std::string out;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        if (i) out += std::string(P(DIM)) + " -> " + P(RESET);
        const Node& n = t.nodes[nodes[i]];
        const char* col = n.crown ? RED : (n.entry ? GREEN : WHITE);
        out += std::string(P(col)) + n.id + P(RESET);
    }
    return out;
}

std::string techniques(const Topology& t, const std::vector<int>& edges) {
    std::string out;
    std::set<std::string> seen;
    for (int e : edges) {
        const std::string& m = t.edges[e].mitre;
        if (m == "-" || !seen.insert(m).second) continue;
        if (!out.empty()) out += " ";
        out += m;
    }
    return out.empty() ? "-" : out;
}

void printHeader(const Topology& t, const Analysis& a, const Palette& P) {
    std::string title = std::string("  ShadowPath v") + kVersion + "  |  Attack Graph Correlation & Min-Cut Remediation Engine";
    std::string bar(title.size() + 2, '=');
    std::cout << P(CYAN) << P(BOLD) << bar << "\n" << title << "\n" << bar << P(RESET) << "\n";
    std::vector<std::string> en, cr;
    for (int e : a.entries) en.push_back(t.nodes[e].id);
    for (int c : a.crowns) cr.push_back(t.nodes[c].id);
    auto list = [](const std::vector<std::string>& v) {
        std::string s;
        for (std::size_t i = 0; i < v.size(); ++i) { if (i) s += ", "; s += v[i]; }
        return s;
    };
    std::cout << "  Topology     : " << t.name << "  (" << t.nodes.size() << " nodes, " << t.edges.size() << " trust edges)\n";
    std::cout << "  Entry points : " << P(GREEN) << list(en) << P(RESET) << "\n";
    std::cout << "  Crown jewels : " << P(RED) << list(cr) << P(RESET) << "\n";
    std::cout << "  Attack paths : " << P(BOLD) << a.totalPaths << P(RESET)
              << " simple paths from entry points to crown jewels"
              << (a.pathCapHit ? " (enumeration capped)" : "") << "\n";
}

void sectionTitle(const std::string& s, const Palette& P) {
    std::cout << "\n" << P(BOLD) << P(WHITE) << s << P(RESET) << "\n";
    std::cout << P(DIM) << std::string(s.size(), '-') << P(RESET) << "\n";
}

void printKillChains(const Topology& t, const Analysis& a, const Palette& P) {
    sectionTitle("[1] Shortest Kill-Chains (Dijkstra, lowest attacker cost)", P);
    if (a.chains.empty()) {
        std::cout << "  " << P(GREEN) << "No kill-chain found: no crown jewel is reachable from the entry points." << P(RESET) << "\n";
        return;
    }
    std::size_t kw = std::string("KILL-CHAIN").size();
    for (const KillChain& kc : a.chains) kw = std::max(kw, joinNodes(t, kc.nodes, " -> ").size());
    kw += 2;
    std::cout << "  " << P(DIM) << pad("#", 3) << pad("KILL-CHAIN", kw) << pad("HOPS", 6, true)
              << "  " << pad("COST", 6, true) << "  " << "MITRE ATT&CK" << P(RESET) << "\n";
    int i = 1;
    for (const KillChain& kc : a.chains) {
        std::string plain = joinNodes(t, kc.nodes, " -> ");
        std::string colored = nodePathColored(t, kc.nodes, P);
        std::string cell = colored + std::string(kw - plain.size(), ' ');
        const char* costCol = kc.cost <= 5.0 ? RED : (kc.cost <= 8.0 ? YELLOW : WHITE);
        std::cout << "  " << pad(std::to_string(i++), 3) << cell
                  << pad(std::to_string(kc.edges.size()), 6, true) << "  "
                  << P(costCol) << pad(fmt1(kc.cost), 6, true) << P(RESET) << "  "
                  << P(BLUE) << techniques(t, kc.edges) << P(RESET) << "\n";
    }
    if (!a.unreachable.empty()) {
        std::string pairs;
        for (const auto& pr : a.unreachable) {
            if (!pairs.empty()) pairs += ", ";
            pairs += t.nodes[pr.first].id + " -> " + t.nodes[pr.second].id;
        }
        std::cout << "  " << P(GREEN) << "No path for " << a.unreachable.size() << " pair(s): " << pairs << P(RESET) << "\n";
    }
}

const char* blastLevel(const BlastRow& r, std::size_t crownCount) {
    if (crownCount && r.crowns == static_cast<int>(crownCount)) return "CRITICAL";
    if (r.crowns > 0) return "HIGH";
    if (r.critical > 0) return "MEDIUM";
    return "LOW";
}

const char* levelColor(const std::string& lvl) {
    if (lvl == "CRITICAL") return RED;
    if (lvl == "HIGH") return ORANGE;
    if (lvl == "MEDIUM") return YELLOW;
    return CYAN;
}

void printBlast(const Topology& t, const Analysis& a, const Palette& P) {
    sectionTitle("[2] Blast-Radius Score (assets reachable if the node is compromised)", P);
    std::cout << "  " << P(DIM) << pad("NODE", 16) << pad("ZONE", 10) << pad("CROWNS", 8, true)
              << pad("CRITICAL", 10, true) << pad("ASSETS", 8, true) << pad("PATHS", 7, true)
              << "  " << pad("SCORE", 6, true) << "  LEVEL" << P(RESET) << "\n";
    for (const BlastRow& r : a.blast) {
        const Node& n = t.nodes[r.node];
        std::string lvl = blastLevel(r, a.crowns.size());
        const char* nc = n.crown ? RED : (n.entry ? GREEN : WHITE);
        std::cout << "  " << P(nc) << pad(n.id, 16) << P(RESET) << pad(n.zone, 10)
                  << pad(std::to_string(r.crowns), 8, true) << pad(std::to_string(r.critical), 10, true)
                  << pad(std::to_string(r.total), 8, true) << pad(std::to_string(r.paths), 7, true)
                  << "  " << pad(fmt1(r.score), 6, true) << "  "
                  << P(levelColor(lvl)) << lvl << P(RESET) << "\n";
    }
    std::cout << "  " << P(DIM) << "CROWNS includes the node itself when it is a crown jewel. PATHS = attack paths crossing the node."
              << P(RESET) << "\n";
}

void printShadow(const Topology& t, const Analysis& a, const Palette& P) {
    sectionTitle("[3] Shadow-Trust Violations (transitive trust across zones)", P);
    if (!t.hasZones) {
        std::cout << "  " << P(DIM) << "No zone trust levels declared in the topology, skipping." << P(RESET) << "\n";
        return;
    }
    if (a.shadow.empty()) {
        std::cout << "  " << P(GREEN) << "No shadow-trust paths found." << P(RESET) << "\n";
        return;
    }
    int i = 1;
    const std::size_t shown = std::min(a.shadow.size(), kShadowShown);
    for (std::size_t si = 0; si < shown; ++si) {
        const ShadowTrust& st = a.shadow[si];
        std::string zones;
        std::string last;
        for (int nd : st.nodes) {
            const std::string& z = t.nodes[nd].zone;
            if (z == last) continue;
            if (!zones.empty()) zones += " > ";
            zones += z;
            last = z;
        }
        std::cout << "  " << P(YELLOW) << "[SHADOW] " << P(RESET) << "#" << pad(std::to_string(i++), 3)
                  << nodePathColored(t, st.nodes, P) << "\n";
        std::string via;
        for (int k : st.enabling) {
            const Edge& e = t.edges[st.edges[k]];
            if (!via.empty()) via += ", ";
            via += e.id + " " + e.type + (e.stale ? " (stale)" : "");
        }
        std::cout << "           " << P(DIM) << "zones: " << P(RESET) << zones
                  << P(DIM) << "   enters trusted zone at: " << P(RESET) << t.nodes[st.crossedInto].id << "\n";
        std::cout << "           " << P(DIM) << "implicit trust via: " << P(RESET) << P(ORANGE) << via << P(RESET) << "\n";
    }
    std::cout << "  " << P(BOLD) << a.shadow.size() << P(RESET) << " shadow-trust paths found";
    if (shown < a.shadow.size())
        std::cout << P(DIM) << " (top " << shown << " shown, use --json for the full list)" << P(RESET);
    std::cout << "\n";
}

void printRemediation(const Topology& t, const Analysis& a, const Palette& P) {
    const Remediation& r = a.rem;
    sectionTitle("[4] Minimum-Cut Remediation Choke Points", P);
    std::cout << "  Exact min edge cut (max-flow / Edmonds-Karp): " << P(BOLD) << r.minCut << P(RESET)
              << " edges must be removed to isolate every crown jewel\n";
    if (r.picks.empty()) {
        std::cout << "  " << P(GREEN) << "Nothing to remediate: crown jewels are already isolated." << P(RESET) << "\n";
        return;
    }
    std::cout << "\n  " << P(DIM) << pad("#", 3) << pad("EDGE", 8) << pad("RELATION", 37) << pad("TYPE", 21)
              << pad("PATHS HIT", 10, true) << "  " << pad("CUMULATIVE CUT", 14, true) << P(RESET) << "\n";
    int i = 1;
    for (const ChokePoint& cp : r.picks) {
        const Edge& e = t.edges[cp.edge];
        std::string rel = t.nodes[e.from].id + " -> " + t.nodes[e.to].id;
        std::cout << "  " << pad(std::to_string(i++), 3) << P(BOLD) << pad(e.id, 8) << P(RESET) << pad(rel, 37)
                  << pad(e.type + (e.stale ? " *" : ""), 21)
                  << pad(std::to_string(cp.pathsHit) + " (" + fmt1(cp.pathsHitPct) + "%)", 10, true) << "  "
                  << P(cp.cumulativeCutPct >= 99.95 ? GREEN : YELLOW)
                  << pad(fmt1(cp.cumulativeCutPct) + "%", 14, true) << P(RESET) << "\n";
    }
    std::cout << "  " << P(DIM) << "* = stale rule or credential" << P(RESET) << "\n\n";
    std::cout << "  Attack paths before remediation : " << r.pathsBefore << "\n";
    std::cout << "  Attack paths after remediation  : " << (r.verified ? P(GREEN) : RED) << r.pathsAfter << P(RESET) << "\n";
    double cut = r.pathsBefore ? 100.0 * (r.pathsBefore - r.pathsAfter) / r.pathsBefore : 100.0;
    std::cout << "  Result: removing " << P(BOLD) << r.picks.size() << P(RESET) << " edges cuts "
              << P(BOLD) << P(r.verified ? GREEN : RED) << fmt1(cut) << "%" << P(RESET)
              << " of attack paths to crown jewels";
    if (r.greedyOptimal) std::cout << " (matches the exact min-cut)";
    std::cout << "\n";
}

std::string jstr(const std::string& s) { return "\"" + jsonEscape(s) + "\""; }

void printJson(const Topology& t, const Analysis& a, bool remediate, double ms) {
    auto id = [&](int n) { return jstr(t.nodes[n].id); };
    std::cout << std::fixed;
    std::cout << "{\n  \"tool\": \"ShadowPath\",\n  \"version\": \"" << kVersion << "\",\n";
    std::cout << "  \"topology\": " << jstr(t.name) << ",\n";
    std::cout << "  \"nodes\": " << t.nodes.size() << ",\n  \"edges\": " << t.edges.size() << ",\n";
    std::cout << "  \"entry_points\": [";
    for (std::size_t i = 0; i < a.entries.size(); ++i) std::cout << (i ? ", " : "") << id(a.entries[i]);
    std::cout << "],\n  \"crown_jewels\": [";
    for (std::size_t i = 0; i < a.crowns.size(); ++i) std::cout << (i ? ", " : "") << id(a.crowns[i]);
    std::cout << "],\n  \"attack_paths\": " << a.totalPaths << ",\n";

    std::cout << "  \"kill_chains\": [\n";
    for (std::size_t i = 0; i < a.chains.size(); ++i) {
        const KillChain& kc = a.chains[i];
        std::cout << "    {\"entry\": " << id(kc.entry) << ", \"crown_jewel\": " << id(kc.crown)
                  << ", \"hops\": " << kc.edges.size() << ", \"cost\": " << std::setprecision(2) << kc.cost
                  << ", \"path\": [";
        for (std::size_t k = 0; k < kc.nodes.size(); ++k) std::cout << (k ? ", " : "") << id(kc.nodes[k]);
        std::cout << "], \"edges\": [";
        for (std::size_t k = 0; k < kc.edges.size(); ++k) std::cout << (k ? ", " : "") << jstr(t.edges[kc.edges[k]].id);
        std::cout << "], \"mitre\": [";
        bool first = true;
        std::set<std::string> seen;
        for (int e : kc.edges) {
            const std::string& m = t.edges[e].mitre;
            if (m == "-" || !seen.insert(m).second) continue;
            std::cout << (first ? "" : ", ") << jstr(m);
            first = false;
        }
        std::cout << "]}" << (i + 1 < a.chains.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n";

    std::cout << "  \"blast_radius\": [\n";
    for (std::size_t i = 0; i < a.blast.size(); ++i) {
        const BlastRow& r = a.blast[i];
        std::cout << "    {\"node\": " << id(r.node) << ", \"zone\": " << jstr(t.nodes[r.node].zone)
                  << ", \"crowns_reachable\": " << r.crowns << ", \"critical_reachable\": " << r.critical
                  << ", \"assets_reachable\": " << r.total << ", \"attack_paths\": " << r.paths
                  << ", \"score\": " << std::setprecision(1) << r.score
                  << ", \"level\": \"" << blastLevel(r, a.crowns.size()) << "\"}"
                  << (i + 1 < a.blast.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n";

    std::cout << "  \"shadow_trust\": [\n";
    for (std::size_t i = 0; i < a.shadow.size(); ++i) {
        const ShadowTrust& st = a.shadow[i];
        std::cout << "    {\"path\": [";
        for (std::size_t k = 0; k < st.nodes.size(); ++k) std::cout << (k ? ", " : "") << id(st.nodes[k]);
        std::cout << "], \"enters_trusted_zone_at\": " << id(st.crossedInto) << ", \"implicit_trust_edges\": [";
        for (std::size_t k = 0; k < st.enabling.size(); ++k)
            std::cout << (k ? ", " : "") << jstr(t.edges[st.edges[st.enabling[k]]].id);
        std::cout << "]}" << (i + 1 < a.shadow.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n";

    const Remediation& r = a.rem;
    std::cout << "  \"remediation\": {\n    \"min_cut\": " << r.minCut << ",\n    \"choke_points\": [\n";
    for (std::size_t i = 0; i < r.picks.size(); ++i) {
        const ChokePoint& cp = r.picks[i];
        const Edge& e = t.edges[cp.edge];
        std::cout << "      {\"edge\": " << jstr(e.id) << ", \"from\": " << id(e.from) << ", \"to\": " << id(e.to)
                  << ", \"type\": " << jstr(e.type) << ", \"stale\": " << (e.stale ? "true" : "false")
                  << ", \"paths_hit\": " << cp.pathsHit
                  << ", \"paths_hit_pct\": " << std::setprecision(1) << cp.pathsHitPct
                  << ", \"paths_remaining\": " << cp.remainingAfter
                  << ", \"cumulative_cut_pct\": " << std::setprecision(1) << cp.cumulativeCutPct << "}"
                  << (i + 1 < r.picks.size() ? "," : "") << "\n";
    }
    std::cout << "    ],\n    \"paths_before\": " << r.pathsBefore << ",\n    \"paths_after\": " << r.pathsAfter
              << ",\n    \"verified_isolated\": " << (r.verified ? "true" : "false")
              << ",\n    \"matches_exact_min_cut\": " << (r.greedyOptimal ? "true" : "false") << "\n  },\n";
    (void)remediate;
    std::cout << "  \"elapsed_ms\": " << std::setprecision(3) << ms << "\n}\n";
}

void usage() {
    std::cout <<
        "ShadowPath v" << kVersion << " - attack graph correlation and min-cut remediation analysis\n"
        "Author: Naif Nasser Aldossari (github.com/naif90A)\n\n"
        "Usage: shadowpath --input <topology.json> [options]\n\n"
        "Options:\n"
        "  --input, -i <file>    Topology file (JSON)\n"
        "  --entry <node>        Use only this entry point (default: nodes with \"entry\": true)\n"
        "  --crown <a,b,...>     Crown jewels to protect (default: nodes with \"crown_jewel\": true)\n"
        "  --remediate           Show minimum-cut remediation choke points\n"
        "  --json                Print the full analysis as JSON\n"
        "  --no-color            Disable ANSI colors\n"
        "  --version             Print version and exit\n"
        "  --help, -h            Show this help\n";
}

std::vector<std::string> splitComma(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == ',') { if (!cur.empty()) out.push_back(cur); cur.clear(); }
        else if (c != ' ') cur.push_back(c);
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    std::string input, entryArg, crownArg;
    bool json = false, remediate = false, noColor = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string(name) + " requires a value");
            return argv[++i];
        };
        try {
            if (arg == "--input" || arg == "-i") input = need("--input");
            else if (arg.rfind("--input=", 0) == 0) input = arg.substr(8);
            else if (arg == "--entry") entryArg = need("--entry");
            else if (arg == "--crown") crownArg = need("--crown");
            else if (arg == "--json") json = true;
            else if (arg == "--remediate") remediate = true;
            else if (arg == "--no-color") noColor = true;
            else if (arg == "--color") noColor = false;
            else if (arg == "--version") { std::cout << "ShadowPath " << kVersion << "\n"; return 0; }
            else if (arg == "--help" || arg == "-h") { usage(); return 0; }
            else { std::cerr << "shadowpath: unknown option '" << arg << "'\n"; usage(); return 2; }
        } catch (const std::exception& ex) {
            std::cerr << "shadowpath: " << ex.what() << "\n";
            return 2;
        }
    }

    if (input.empty()) {
        std::cerr << "shadowpath: --input <topology.json> is required\n";
        usage();
        return 2;
    }

    try {
        Topology t = loadTopology(input);

        std::vector<int> entries, crowns;
        if (!entryArg.empty()) {
            auto it = t.index.find(entryArg);
            if (it == t.index.end()) throw std::runtime_error("unknown entry node '" + entryArg + "'");
            entries.push_back(it->second);
        } else {
            for (std::size_t i = 0; i < t.nodes.size(); ++i)
                if (t.nodes[i].entry) entries.push_back(static_cast<int>(i));
        }
        if (!crownArg.empty()) {
            for (const std::string& c : splitComma(crownArg)) {
                auto it = t.index.find(c);
                if (it == t.index.end()) throw std::runtime_error("unknown crown jewel node '" + c + "'");
                if (std::find(crowns.begin(), crowns.end(), it->second) == crowns.end())
                    crowns.push_back(it->second);
            }
        } else {
            for (std::size_t i = 0; i < t.nodes.size(); ++i)
                if (t.nodes[i].crown) crowns.push_back(static_cast<int>(i));
        }
        if (entries.empty()) throw std::runtime_error("no entry points: mark nodes with \"entry\": true or pass --entry");
        if (crowns.empty()) throw std::runtime_error("no crown jewels: mark nodes with \"crown_jewel\": true or pass --crown");
        for (int s : entries)
            if (std::find(crowns.begin(), crowns.end(), s) != crowns.end())
                throw std::runtime_error("node '" + t.nodes[s].id + "' cannot be both an entry point and a crown jewel");

        auto t0 = std::chrono::steady_clock::now();
        Analysis a = analyze(t, entries, crowns);
        auto t1 = std::chrono::steady_clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        if (json) {
            printJson(t, a, remediate, ms);
            return 0;
        }

        bool color = !noColor && std::getenv("NO_COLOR") == nullptr;
        Palette P{color};
        printHeader(t, a, P);
        printKillChains(t, a, P);
        printBlast(t, a, P);
        printShadow(t, a, P);
        if (remediate) printRemediation(t, a, P);

        std::size_t crit = 0;
        for (const BlastRow& r : a.blast)
            if (std::string(blastLevel(r, a.crowns.size())) == "CRITICAL") ++crit;

        std::string bar(76, '=');
        std::cout << "\n" << P(CYAN) << bar << P(RESET) << "\n";
        std::cout << "  Summary: " << a.chains.size() << " kill-chains | " << a.totalPaths << " attack paths | "
                  << a.shadow.size() << " shadow-trust paths | " << crit << " critical blast-radius nodes";
        if (remediate) std::cout << " | min-cut " << a.rem.minCut;
        std::cout << "\n";
        std::ostringstream ts;
        ts << std::fixed << std::setprecision(3) << ms;
        std::cout << "  Analysis completed in " << P(GREEN) << ts.str() << " ms" << P(RESET) << "\n";
        std::cout << P(CYAN) << bar << P(RESET) << "\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "shadowpath: error: " << ex.what() << "\n";
        return 1;
    }
}
