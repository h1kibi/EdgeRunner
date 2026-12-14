// Command edgerunner-bench aggregates EdgeRunner L3 benchmark runs into a pass^k /
// Pass@k and cost report. It never invokes the scanner or an LLM; feed it one
// JSON run per attempt from the benchmark harness.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Autumn-27/artex/internal/bench"
)

func main() {
	input := flag.String("input", "-", "JSON run file, or - for stdin")
	rounds := flag.Int("rounds", 3, "required attempts per task (N>=3)")
	flag.Parse()

	var reader io.Reader = os.Stdin
	if *input != "-" {
		file, err := os.Open(*input)
		if err != nil {
			fail(err)
		}
		defer file.Close()
		reader = file
	}
	var runs []bench.Run
	if err := json.NewDecoder(reader).Decode(&runs); err != nil {
		fail(fmt.Errorf("decode runs: %w", err))
	}
	report, err := bench.Summarize(runs, *rounds)
	if err != nil {
		fail(err)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "edgerunner-bench:", err)
	os.Exit(1)
}
