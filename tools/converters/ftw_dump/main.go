// ftw_dump prints, for every stage of the go-ftw test files matching a glob,
// the exact request bytes go-ftw would send, plus the expected output.
// It uses go-ftw's own loader and request builder (runner.getRequestFromTest
// + ftwhttp.BuildRequest), so the bytes match a real go-ftw run.
//
//	ftw_dump '<dir>/**/*.yaml' > stages.jsonl
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/rs/zerolog"

	"github.com/coreruleset/go-ftw/v2/ftwhttp"
	"github.com/coreruleset/go-ftw/v2/test"
	"github.com/coreruleset/go-ftw/v2/utils"
)

type stageOut struct {
	File     string          `json:"file"`
	RuleID   uint            `json:"rule_id"`
	TestID   uint            `json:"test_id"`
	Stage    int             `json:"stage"`
	Desc     string          `json:"desc,omitempty"`
	DestAddr string          `json:"dest_addr,omitempty"`
	Port     int             `json:"port,omitempty"`
	RawB64   string          `json:"raw_b64"`
	Output   json.RawMessage `json:"output"`
	Error    string          `json:"error,omitempty"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ftw_dump GLOB")
		os.Exit(2)
	}
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	tests, err := test.GetTestsFromFiles(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	for _, ft := range tests {
		for _, tc := range ft.Tests {
			for si := range tc.Stages {
				st := tc.Stages[si]
				in := test.NewInput(&st.Input)
				out := stageOut{File: ft.FileName, RuleID: tc.RuleId, TestID: tc.TestId, Stage: si,
					DestAddr: in.GetDestAddr(), Port: in.GetPort()}
				out.Desc = tc.TestDescription
				var raw []byte
				if utils.IsNotEmpty(in.EncodedRequest) {
					raw, err = base64.StdEncoding.DecodeString(in.EncodedRequest)
				} else {
					rl := &ftwhttp.RequestLine{Method: in.GetMethod(), URI: in.GetURI(), Version: in.GetVersion()}
					//nolint:staticcheck
					req := ftwhttp.NewRequest(rl, in.GetHeaders(), in.GetData(), *in.AutocompleteHeaders)
					raw, err = ftwhttp.BuildRequest(req)
				}
				if err != nil {
					out.Error = err.Error()
				}
				out.RawB64 = base64.StdEncoding.EncodeToString(raw)
				out.Output, _ = json.Marshal(st.Output)
				if err := enc.Encode(out); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
			}
		}
	}
}
