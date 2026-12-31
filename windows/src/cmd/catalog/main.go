package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sorryrkn/internal/core"
)

func main() {
	source := os.Args[1]
	target := source
	if len(os.Args) > 2 {
		target = os.Args[2]
	}
	c, e := core.CatalogFromDir(source, "Flowseal 2.0.0")
	if e != nil {
		panic(e)
	}
	if e = core.SaveJSON(filepath.Join(target, "profiles.json"), c); e != nil {
		panic(e)
	}
	for _, p := range c.Profiles {
		if _, e = core.ResolveArgs(p, target, filepath.Join(target, "bin")); e != nil {
			panic(e)
		}
	}
	fmt.Println("Profiles:", len(c.Profiles))
}
