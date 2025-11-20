package phishing

func Homographs(v string) (homographs []string) {
	for i, c := range v {
		permutations := ASCIIPermutations[c]
		if permutations == nil {
			continue
		}
		for _, p := range permutations {
			alt := v[:i] + p + v[i+1:]
			homographs = append(homographs, alt)
		}
	}
	return homographs
}

var ASCIIPermutations = [...][]string{
	// Digits:
	'0': {"o"},
	'1': {"l"},
	'2': nil,
	'3': nil,
	'4': nil,
	'5': {"s"},
	'6': {"b"},
	'7': nil,
	'8': nil,
	'9': {"g"},
	// Lowercase latin letters.
	'a': nil,
	'b': {"6"},
	'c': nil,
	'd': {"b"},
	'e': nil,
	'f': nil,
	'g': {"9"},
	'h': nil,
	'i': {"l"},
	'j': nil,
	'k': nil,
	'l': {"i"},
	'm': {"n", "rn"},
	'n': nil,
	'o': {"0"},
	'p': nil,
	'q': {"9"},
	'r': nil,
	's': {"5"},
	't': nil,
	'u': {"v"},
	'v': {"u"},
	'w': {"vv", "uu"},
	'x': nil,
	'y': nil,
	'z': nil,
}

func SimilarETLDs(etld string) []string { return ETLDPermutations[etld] }

var ETLDPermutations = map[string][]string{
	"com": {"cm"},
	"cm":  {"com"},
}
