package sec

import "strings"

func Defang(v string) (safe string) {
	v = strings.ReplaceAll(v, "@", "[@]")
	v = strings.ReplaceAll(v, ".", "[.]")
	v = strings.ReplaceAll(v, "://", "[://]")
	return v
}
