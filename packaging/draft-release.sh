#!/bin/bash
# Draft the GitHub release of a version tag (ADR-0108):
#   draft-release.sh check TAG   fails unless TAG is `v` and the version
#   draft-release.sh draft TAG   drafts the release with the built package
set -euo pipefail

command=${1:?}
tag=${2:?}
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
if [[ "$tag" != "v$version" ]]; then
	echo "tag $tag does not name version $version of Cargo.toml" >&2
	exit 1
fi

case "$command" in
check) ;;
draft)
	shopt -s nullglob
	debs=(target/debian/riscsi_"$version"+git*_amd64.deb)
	if ((${#debs[@]} != 1)); then
		echo "expected one package of $version in target/debian, found ${#debs[@]}" >&2
		exit 1
	fi
	read -r sum _ < <(sha256sum "${debs[0]}")
	gh release create "$tag" "${debs[0]}" \
		--verify-tag --draft --title "riscsi $version" --notes-file - <<-NOTES
		The package is for Debian 13 (trixie) on amd64:

		\`\`\`bash
		sudo apt install ./riscsi_*_amd64.deb
		\`\`\`

		SHA-256 of the package: \`$sum\`
	NOTES
	;;
*)
	echo "unknown command $command" >&2
	exit 2
	;;
esac
