// Run with the same build tags as lego. No ACME or DNS requests are made.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/pe"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/providers/dns"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func must[T any](v T, err error) T {
	check(err)
	return v
}

func require(ok bool, format string, args ...any) {
	if !ok {
		log.Fatalf(format, args...)
	}
}

func inspect(exe, tags, report string) int {
	b := must(buildinfo.ReadFile(exe))
	require(b.GoVersion == "go"+os.Getenv("GO_VERSION"), "unexpected toolchain %s", b.GoVersion)
	settings := map[string]string{}
	for _, s := range b.Settings {
		settings[s.Key] = s.Value
	}
	for k, want := range map[string]string{
		"GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0",
		"vcs.revision": os.Getenv("GITHUB_SHA"), "vcs.modified": "false",
		"-tags": tags, "-trimpath": "true",
	} {
		require(settings[k] == want, "%s = %q, want %q", k, settings[k], want)
	}

	f := must(pe.Open(exe))
	defer f.Close()
	h, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	require(ok && f.Machine == pe.IMAGE_FILE_MACHINE_AMD64, "expected AMD64 PE32+")
	imports := must(f.ImportedSymbols())
	require(len(imports) != 0, "no PE imports found")
	slices.Sort(imports)
	fmt.Fprintf(os.Stdout, "PE AMD64 OS %d.%d subsystem %d.%d, %d imports\n",
		h.MajorOperatingSystemVersion, h.MinorOperatingSystemVersion,
		h.MajorSubsystemVersion, h.MinorSubsystemVersion, len(imports))
	check(os.WriteFile(report+"-imports.txt", []byte(strings.Join(imports, "\n")+"\n"), 0644))
	return len(b.Deps)
}

func smoke(exe, report string, light bool) int {
	run := func(args ...string) string {
		return string(must(exec.Command(exe, args...).Output()))
	}
	version := strings.TrimSpace(run("--version"))
	require(version == "lego version "+os.Getenv("GITHUB_SHA")+" windows/amd64", "unexpected %s", version)
	help := run("run", "--help")
	for _, token := range []string{"--profile", "--key-type", "RSA2048", "EC256", "MLDSA44"} {
		require(strings.Contains(help, token), "missing %s in run --help", token)
	}
	codes := dns.GetProviderCodes()
	slices.Sort(codes)
	require(slices.Contains(codes, "acmedns"), "ACME-DNS missing")
	require(strings.Contains(run("dnshelp"), strings.Join(codes, ", ")), "CLI provider list mismatch")
	check(os.WriteFile(report+"-providers.txt", []byte(strings.Join(codes, "\n")+"\n"), 0644))

	// Only construct providers. Never call Present, CleanUp or any account API.
	check(os.Setenv("ACME_DNS_API_BASE", "https://acme-dns.invalid"))
	check(os.Setenv("ACME_DNS_STORAGE_PATH", filepath.Join(filepath.Dir(exe), "unused.json")))
	for _, name := range []string{"acmedns", "acme-dns"} {
		p := must(dns.NewDNSChallengeProviderByName(name))
		require(fmt.Sprintf("%T", p) == "*acmedns.DNSProvider", "unexpected %s provider %T", name, p)
	}
	if light {
		require(slices.Equal(codes, []string{"acmedns"}), "unexpected providers %v", codes)
		_, err := dns.NewDNSChallengeProviderByName("cloudflare")
		require(err != nil && strings.Contains(err.Error(), "unrecognized DNS provider"), "wrong exclusion error: %v", err)
		fmt.Println("cloudflare rejected by factory")
	} else {
		require(slices.Contains(codes, "cloudflare"), "incomplete full build")
	}
	for _, name := range []string{"acmedns", "acme-dns", "cloudflare"} {
		err := exec.Command(exe, "dnshelp", "-c", name).Run()
		fmt.Printf("dnshelp -c %s available=%t\n", name, err == nil)
	}
	fmt.Println(version, "run --help OK, acmedns and acme-dns factory OK")
	return len(codes)
}

// Fixed order, metadata and compression for comparable packages.
func pack(exe, dest string) {
	out := must(os.Create(dest))
	z := zip.NewWriter(out)
	for _, name := range []string{exe, "LICENSE"} {
		h := &zip.FileHeader{Name: filepath.Base(name), Method: zip.Deflate}
		h.SetMode(0644)
		h.Modified = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
		w := must(z.CreateHeader(h))
		in := must(os.Open(name))
		must(io.Copy(w, in))
		check(in.Close())
	}
	check(z.Close())
	check(out.Close())
}

func main() {
	kind, tags, work := os.Args[1], os.Args[2], os.Args[3]
	exe := filepath.Join(work, kind, "lego.exe")
	report := filepath.Join(work, "reports", kind)
	modules := inspect(exe, tags, report)
	providers := smoke(exe, report, kind == "acmedns")
	dest := filepath.Join(work, "lego-windows-amd64-"+kind+"-"+os.Getenv("GITHUB_SHA")[:12]+".zip")
	pack(exe, dest)
	var summary strings.Builder
	fmt.Fprintf(&summary, "%s: %d DNS providers, %d dependency modules\n", kind, providers, modules)
	for _, name := range []string{exe, dest} {
		in := must(os.Open(name))
		h := sha256.New()
		size := must(io.Copy(h, in))
		check(in.Close())
		fmt.Fprintf(&summary, "%s %d bytes SHA256 %x\n", filepath.Base(name), size, h.Sum(nil))
	}
	fmt.Print(summary.String())
	check(os.WriteFile(report+"-summary.txt", []byte(summary.String()), 0644))
}
