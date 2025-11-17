package wordlist

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

func Read(fpath string) (words []string) {
	f, err := os.Open(fpath)
	if err != nil {
		panic(fmt.Errorf("open file: %w", err))
	}
	defer f.Close()

	bufr := bufio.NewReader(f)
	for i := 0; true; i++ {
		line, err := bufr.ReadString('\n')
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			panic(fmt.Errorf("read line (%d): %w", i, err))
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue // Ignore blank lines.
		}
		words = append(words, line)
	}
	return words
}
