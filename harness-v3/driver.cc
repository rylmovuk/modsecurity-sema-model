/*
 * Drives libmodsecurity with transactions from stdin (differential-testing
 * harness): the API calls of a connector, with no HTTP server in the way.
 *
 *     driver POLICY.conf... < frames > events
 *
 * Each frame is one line of space-separated tokens, strings base64-encoded
 * ("-" for an empty one):
 *
 *     id method uri version n (name value)*n body status m (name value)*m body
 *
 * Trace events go to MODSEC_TRACE_FILE (patches/0001-structured-trace.patch);
 * run_v3.py points it at stdout. After them each transaction ends with
 *     {"ev": "done", "txid", "status", "disruptive", "phase"}
 * "phase" is the phase of the intervention, 0 without one. On startup the
 * driver prints {"ev": "ready"} or {"ev": "load_error", "msg"}.
 */
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include <modsecurity/modsecurity.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/transaction.h>

using modsecurity::ModSecurity;
using modsecurity::ModSecurityIntervention;
using modsecurity::RuleMessage;
using modsecurity::RulesSet;
using modsecurity::Transaction;

static std::string current_id;

static std::string unb64(const std::string &s) {
    static const std::string abc =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    if (s == "-") {
        return out;
    }
    unsigned val = 0;
    int bits = -8;
    for (char c : s) {
        if (c == '=') {
            break;
        }
        val = (val << 6) + abc.find(c);
        bits += 6;
        if (bits >= 0) {
            out += static_cast<char>((val >> bits) & 0xff);
            bits -= 8;
        }
    }
    return out;
}

static std::string esc(const std::string &s) {
    std::string r = "\"";
    char b[8];
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            r += '\\';
            r += static_cast<char>(c);
        } else if (c < 0x20 || c >= 0x7f) {
            std::snprintf(b, sizeof(b), "\\u%04x", c);
            r += b;
        } else {
            r += static_cast<char>(c);
        }
    }
    return r + "\"";
}

/* Rules that log: what go-ftw's expect_ids checks. */
static void log_cb(void *, const void *msg) {
    auto *m = reinterpret_cast<const RuleMessage *>(msg);
    std::printf("{\"txid\": %s, \"ev\": \"logged\", \"id\": \"%ld\"}\n", esc(current_id).c_str(),
        static_cast<long>(m->m_rule.m_ruleId));
    std::fflush(stdout);
}

static std::string token() {
    std::string s;
    std::cin >> s;
    return s;
}

static std::vector<std::pair<std::string, std::string>> headers() {
    int n = std::stoi(token());
    std::vector<std::pair<std::string, std::string>> h;
    for (int i = 0; i < n; i++) {
        std::string k = unb64(token());
        std::string v = unb64(token());
        h.emplace_back(k, v);
    }
    return h;
}

/* Returns true on an intervention. */
static bool check(Transaction *t, int phase, int *status, int *at) {
    ModSecurityIntervention it;
    it.status = 200;
    it.url = nullptr;
    it.log = nullptr;
    it.pause = 0;
    it.disruptive = 0;
    if (!t->intervention(&it)) {
        return false;
    }
    *status = it.status;
    *at = phase;
    std::free(it.log);
    std::free(it.url);
    return true;
}

static void run(ModSecurity *ms, RulesSet *rules) {
    current_id = unb64(token());
    std::string method = unb64(token());
    std::string uri = unb64(token());
    std::string version = unb64(token());
    auto req_headers = headers();
    std::string req_body = unb64(token());
    int status = std::stoi(token());
    auto res_headers = headers();
    std::string res_body = unb64(token());

    auto *t = new Transaction(ms, rules, current_id.c_str(), nullptr);
    int final_status = 200, at = 0;
    bool stop = false;
    t->processConnection("172.17.0.1", 40000, "172.17.0.2", 8080);
    t->processURI(uri.c_str(), method.c_str(), version.c_str());
    stop = check(t, 1, &final_status, &at);
    if (!stop) {
        for (const auto &h : req_headers) {
            t->addRequestHeader(h.first, h.second);
        }
        t->processRequestHeaders();
        stop = check(t, 1, &final_status, &at);
    }
    if (!stop) {
        if (!req_body.empty()) {
            t->appendRequestBody(reinterpret_cast<const unsigned char *>(req_body.data()), req_body.size());
            stop = check(t, 2, &final_status, &at);
        }
        if (!stop) {
            t->processRequestBody();
            stop = check(t, 2, &final_status, &at);
        }
    }
    if (!stop) {
        for (const auto &h : res_headers) {
            t->addResponseHeader(h.first, h.second);
        }
        t->processResponseHeaders(status, "HTTP/1.1");
        stop = check(t, 3, &final_status, &at);
    }
    if (!stop) {
        if (!res_body.empty()) {
            t->appendResponseBody(reinterpret_cast<const unsigned char *>(res_body.data()), res_body.size());
            stop = check(t, 4, &final_status, &at);
        }
        if (!stop) {
            t->processResponseBody();
            stop = check(t, 4, &final_status, &at);
        }
    }
    t->processLogging();
    std::printf("{\"txid\": %s, \"ev\": \"done\", \"status\": %d, \"disruptive\": %s, \"phase\": %d}\n",
        esc(current_id).c_str(), final_status, at ? "true" : "false", at);
    std::fflush(stdout);
    delete t;
}

int main(int argc, char **argv) {
    auto *ms = new ModSecurity();
    ms->setServerLogCb(log_cb, modsecurity::RuleMessageLogProperty);
    auto *rules = new RulesSet();
    for (int i = 1; i < argc; i++) {
        if (rules->loadFromUri(argv[i]) < 0) {
            std::printf("{\"ev\": \"load_error\", \"msg\": %s}\n", esc(rules->getParserError()).c_str());
            return 3;
        }
    }
    std::printf("{\"ev\": \"ready\"}\n");
    std::fflush(stdout);
    while (std::cin >> std::ws, !std::cin.eof()) {
        run(ms, rules);
    }
    delete rules;
    delete ms;
    return 0;
}
