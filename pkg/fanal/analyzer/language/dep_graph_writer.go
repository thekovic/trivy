package language

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/licensing"
)

var lock = &sync.Mutex{}

type dependencyGraphWriter struct {
	count int
}

var singleInstance *dependencyGraphWriter

func getDependencyGraphWriter() *dependencyGraphWriter {
	if singleInstance == nil {
		lock.Lock()
		defer lock.Unlock()
		if singleInstance == nil {
			singleInstance = &dependencyGraphWriter{0}
		}
	}

	return singleInstance
}

const depGraphLocation string = "dep_graphs"

func (dgw *dependencyGraphWriter) WriteDependencyGraphToJson(filePath string, pkgs types.Packages, deps types.Dependencies) error {
	var err error
	var jsonContent []byte

	fileWithoutSlashes := strings.ReplaceAll(filePath, "/", "-")
	pkgsFileName := fmt.Sprintf("%s/%03d_%s_pkgs.json", depGraphLocation, dgw.count, fileWithoutSlashes)
	//depsFileName := fmt.Sprintf("%s/%03d_%s_deps.json", depGraphLocation, dgw.count, fileWithoutSlashes)

	if len(pkgs) == 0 {
		fmt.Printf("ERROR: Package list empty - Cannot write file %s\n", pkgsFileName)
		return nil
	}

	// Make sure the path exists
	dir := filepath.Dir(pkgsFileName)
	err = os.MkdirAll(dir, 0755)
	if err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	depGraph := make(map[string][]string)
	for _, dep := range deps {
		depGraph[dep.ID] = dep.DependsOn
	}

	for i, pkg := range pkgs {
		pkgs[i].DependsOn = depGraph[pkg.ID]

		for j, license := range pkg.Licenses {
			pkgs[i].Licenses[j] = licensing.Normalize(license)
		}
	}

	// Write out pkgs
	jsonContent, err = json.MarshalIndent(pkgs, "", "    ")
	if err != nil {
		return fmt.Errorf("failed to marshal packages to JSON: %w", err)
	}
	fmt.Println("Writing", len(pkgs), "pkgs to", pkgsFileName)
	if err := os.WriteFile(pkgsFileName, jsonContent, 0644); err != nil {
		return fmt.Errorf("failed to write packages file %s: %w", pkgsFileName, err)
	}
	/*
		// Write out deps
		jsonContent, err = json.MarshalIndent(deps, "", "    ")
		if err != nil {
			return fmt.Errorf("failed to marshal dependencies to JSON: %w", err)
		}
		fmt.Println("Writing", len(deps), "deps to", depsFileName)
		if err := os.WriteFile(depsFileName, jsonContent, 0644); err != nil {
			return fmt.Errorf("failed to write dependencies file %s: %w", depsFileName, err)
		}
	*/
	dgw.count++
	return nil
}
