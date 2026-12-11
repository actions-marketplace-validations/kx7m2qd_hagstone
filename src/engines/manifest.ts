import type { EngineName } from "../core/finding.js";

/** Engines that run as a downloaded binary. `pkgrisk` is built in (no binary to resolve). */
export type BinaryEngine = Exclude<EngineName, "pkgrisk">;

/** `${process.platform}-${process.arch}` of the machines we ship engines for. */
export const PLATFORMS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"] as const;
export type Platform = (typeof PLATFORMS)[number];

export interface Artifact {
  url: string;
  sha256: string;
  /**
   * Present when the download is an archive; `member` is the file to extract and
   * `sha256` is the hash of that extracted binary (re-checked before every run).
   */
  archive?: { type: "tar.gz" | "zip"; member: string; sha256: string };
}

/**
 * How the upstream release proves where its files came from. Checked by `npm run verify:engines`
 * (scripts/verify-signatures.ts, CI workflow engine-signatures.yml) whenever this file changes, not at
 * run time: the pinned SHA-256 is what every run enforces. `commit` is the release tag's commit; the
 * signing certificate must name it, so a signature made from any other source is rejected.
 */
export type Provenance =
  /** A checksums file signed with a Sigstore bundle; every artifact's hash must be listed in it. */
  | { kind: "sigstore-checksums"; checksums: string; bundle: string; identity: string; commit: string }
  /** Each artifact signed on its own: `<url>.sig` + `<url>.cert` (cosign sign-blob). */
  | { kind: "sigstore-blob"; identity: string; commit: string }
  /** SLSA provenance from slsa-github-generator, checked with slsa-verifier. */
  | { kind: "slsa"; provenance: string; source: string; tag: string }
  /** Nothing signed upstream: only the (unsigned) published checksums are compared. */
  | { kind: "unsigned"; checksums: string };

export interface EngineSpec {
  version: string;
  binary: string;
  artifacts: Partial<Record<Platform, Artifact>>;
  provenance: Provenance;
}

/**
 * Pinned engine binaries. Bumping a version means: download, verify against the
 * upstream checksum/signature, then update both the version and the sha256 here.
 *
 * osv-scanner and gitleaks hashes match their published checksum files.
 * Signatures and provenance (`provenance` below) are verified by `npm run verify:engines` in CI
 * (.github/workflows/engine-signatures.yml) on every change to this file. Gitleaks publishes no
 * signature, only a checksums file.
 *
 * Trivy's release pipeline was compromised in March 2026 (CVE-2026-33634, malicious v0.69.4):
 * never bump trivy without checking the release against its advisories.
 */
export const ENGINES: Record<BinaryEngine, EngineSpec> = {
  opengrep: {
    version: "1.30.1",
    binary: "opengrep",
    provenance: {
      kind: "sigstore-blob",
      identity: "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/release-v1.30.1",
      commit: "525e67142af506e2f3ea1728d18c5824813f0248",
    },
    artifacts: {
      "darwin-arm64": {
        url: "https://github.com/opengrep/opengrep/releases/download/v1.30.1/opengrep_osx_arm64",
        sha256: "7b788794e111ce3fb83f0aa52c100a3b85d37d8b59482262109031f50d4a8d91",
      },
      "linux-x64": {
        url: "https://github.com/opengrep/opengrep/releases/download/v1.30.1/opengrep_manylinux_x86",
        sha256: "d3195b9d8d5ae93179f6aa5f5daaba6a920a5a09d38c5d5ae5e60924050210c4",
      },
      "darwin-x64": {
        url: "https://github.com/opengrep/opengrep/releases/download/v1.30.1/opengrep_osx_x86",
        sha256: "a8c6d5f51bb38253b48e9a80fca63684aa2a0f9abfeacea27b8d8b5778476bae",
      },
      "linux-arm64": {
        url: "https://github.com/opengrep/opengrep/releases/download/v1.30.1/opengrep_manylinux_aarch64",
        sha256: "a730f6fdce1e978ea29e610a2e0503bfe1ec31fce08979a9a84e3699f03e16ee",
      },
      "win32-x64": {
        url: "https://github.com/opengrep/opengrep/releases/download/v1.30.1/opengrep_windows_x86.exe",
        sha256: "d3a45326ff63cabe90d94ebc679fcd4302440178a0e5bf0248a6f7b610db3b53",
      },
    },
  },
  "osv-scanner": {
    version: "2.6.0",
    binary: "osv-scanner",
    provenance: {
      kind: "slsa",
      provenance: "https://github.com/google/osv-scanner/releases/download/v2.6.0/multiple.intoto.jsonl",
      source: "github.com/google/osv-scanner",
      tag: "v2.6.0",
    },
    artifacts: {
      "darwin-arm64": {
        url: "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_darwin_arm64",
        sha256: "98c460dcd37de25819babd757d04542045b6243113e209edcd4d89fedb0256b4",
      },
      "linux-x64": {
        url: "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_linux_amd64",
        sha256: "ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108",
      },
      "darwin-x64": {
        url: "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_darwin_amd64",
        sha256: "60c5296637e977b28eeda5c7f13573e447659a632922737f94d11fa7e30ad6ca",
      },
      "linux-arm64": {
        url: "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_linux_arm64",
        sha256: "2c71403eb443d05891c4f268c3ad771cf4f16e5443463fd7851ef8f454d3c7e4",
      },
      "win32-x64": {
        url: "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_windows_amd64.exe",
        sha256: "e0ed7644118b717b028c249ee9d3515024e55e8510747ca08906eb96765354d6",
      },
    },
  },
  gitleaks: {
    version: "8.30.1",
    binary: "gitleaks",
    provenance: { kind: "unsigned", checksums: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt" },
    artifacts: {
      "darwin-arm64": {
        url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz",
        sha256: "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
        archive: {
          type: "tar.gz",
          member: "gitleaks",
          sha256: "ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f",
        },
      },
      "linux-x64": {
        url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
        sha256: "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        archive: {
          type: "tar.gz",
          member: "gitleaks",
          sha256: "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509",
        },
      },
      "darwin-x64": {
        url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz",
        sha256: "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
        archive: { type: "tar.gz", member: "gitleaks", sha256: "cee01fea7173f1b779dff188e1c26ecbcb4027d394acc573b23aaf0be260e291" },
      },
      "linux-arm64": {
        url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
        sha256: "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
        archive: { type: "tar.gz", member: "gitleaks", sha256: "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b" },
      },
      "win32-x64": {
        url: "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
        sha256: "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
        archive: { type: "zip", member: "gitleaks.exe", sha256: "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c" },
      },
    },
  },
  trivy: {
    version: "0.76.2",
    binary: "trivy",
    provenance: {
      kind: "sigstore-checksums",
      checksums: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt",
      bundle: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt.sigstore.json",
      identity: "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.2",
      commit: "3f6334d223b52188324af3b9923b4249cd206652",
    },
    artifacts: {
      "darwin-arm64": {
        url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_macOS-ARM64.tar.gz",
        sha256: "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8",
        archive: { type: "tar.gz", member: "trivy", sha256: "7a15c426f963473a485a4f315e21f8e2c881269d500bf0de35da13a4421fa108" },
      },
      "linux-x64": {
        url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz",
        sha256: "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf",
        archive: { type: "tar.gz", member: "trivy", sha256: "6a972c69606c7b3ea4c6bdcc6fc9332ea9ad38381624310c1e85cc77345909f3" },
      },
      "darwin-x64": {
        url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_macOS-64bit.tar.gz",
        sha256: "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b",
        archive: { type: "tar.gz", member: "trivy", sha256: "d92df6dbfad2bc30e05e10508d43cdbc43f1e8553285f9d04473a10545f2e928" },
      },
      "linux-arm64": {
        url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-ARM64.tar.gz",
        sha256: "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3",
        archive: { type: "tar.gz", member: "trivy", sha256: "7844c3851b28470b6d7f0975fa0b3262c5b2272c9a54a91f522801bb8926f51f" },
      },
      "win32-x64": {
        url: "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_windows-64bit.zip",
        sha256: "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6",
        archive: { type: "zip", member: "trivy.exe", sha256: "dd07adf881a72b54d1a922191d62fa939938df2155be85a727da93b67b24e617" },
      },
    },
  },
  syft: {
    version: "1.57.2",
    binary: "syft",
    provenance: {
      kind: "sigstore-checksums",
      checksums: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_checksums.txt",
      bundle: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_checksums.txt.sigstore.json",
      // Anchore releases from a manual run on main; the commit pins it to the v1.57.2 tag.
      identity: "https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main",
      commit: "1a72047fd46c72e0a12ee77e24b23d2316753d08",
    },
    artifacts: {
      "darwin-arm64": {
        url: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_darwin_arm64.tar.gz",
        sha256: "38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224",
        archive: { type: "tar.gz", member: "syft", sha256: "a55d46242c69903c31c10fdceb4579a9f712280b6994001949f8ef634558a99f" },
      },
      "linux-x64": {
        url: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz",
        sha256: "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b",
        archive: { type: "tar.gz", member: "syft", sha256: "17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5" },
      },
      "darwin-x64": {
        url: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_darwin_amd64.tar.gz",
        sha256: "73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908",
        archive: { type: "tar.gz", member: "syft", sha256: "937b74689e65014b1f5720ded9b3bbf6a464c0e3f50f1c162cbaf3373199bd8e" },
      },
      "linux-arm64": {
        url: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_arm64.tar.gz",
        sha256: "8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6",
        archive: { type: "tar.gz", member: "syft", sha256: "2bbe674996bbe831dcc68fa50b0c5e68acd728c5d9da7cc68d88713a9ef6b748" },
      },
      "win32-x64": {
        url: "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_windows_amd64.zip",
        sha256: "0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a",
        archive: { type: "zip", member: "syft.exe", sha256: "5c9d2ba5affae29c3c5ba5796ad28fc72780189fafcb893544325902a298b17e" },
      },
    },
  },
  grype: {
    version: "0.122.1",
    binary: "grype",
    provenance: {
      kind: "sigstore-checksums",
      checksums: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_checksums.txt",
      bundle: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_checksums.txt.sigstore.json",
      identity: "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main",
      commit: "8f3ddeddc4a4ed6314248aaf0a7c510f98db8882",
    },
    artifacts: {
      "darwin-arm64": {
        url: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_darwin_arm64.tar.gz",
        sha256: "8bbb3c01695d1e954875cf9f7403c5d3cdb652caf763867955fad520e3cd6c00",
        archive: { type: "tar.gz", member: "grype", sha256: "df8effdd7d4069cfd8762516aa37ddc9e5bf026469f4f509daae2ef730c517f1" },
      },
      "linux-x64": {
        url: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz",
        sha256: "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538",
        archive: { type: "tar.gz", member: "grype", sha256: "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b" },
      },
      "darwin-x64": {
        url: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_darwin_amd64.tar.gz",
        sha256: "8063aef11b52e6da342068aa6980e92f40b28849eff990c8375a0a8e6b6dfbc5",
        archive: { type: "tar.gz", member: "grype", sha256: "ca82c975f0788c9fa5a882c5eaa4b848e9d2c7c7d28d20519eadfe3cdc9a22f4" },
      },
      "linux-arm64": {
        url: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_arm64.tar.gz",
        sha256: "819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da",
        archive: { type: "tar.gz", member: "grype", sha256: "bd313717cfe7fa6807fed57942b661b02aa1709c77faaf3079a9b217b3a3d98c" },
      },
      "win32-x64": {
        url: "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_windows_amd64.zip",
        sha256: "24e19d6378782d2da343b80c632e342bcdd3bd1bf44e415a0ff81cf85ce1043a",
        archive: { type: "zip", member: "grype.exe", sha256: "663d5d39c88013ef043a159f7ccc3bf6a17a1bb1346edfc2272e2b7e241daf27" },
      },
    },
  },
};

export function currentPlatform(key = `${process.platform}-${process.arch}`): Platform | undefined {
  return (PLATFORMS as readonly string[]).includes(key) ? (key as Platform) : undefined;
}

/** The engine's file name on this platform: Windows needs the `.exe`. */
export function binaryName(spec: Pick<EngineSpec, "binary">, platform = process.platform): string {
  return platform === "win32" ? `${spec.binary}.exe` : spec.binary;
}

export const BINARY_ENGINES = Object.keys(ENGINES) as BinaryEngine[];
