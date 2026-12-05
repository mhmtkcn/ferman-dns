# Arch Linux (AUR) package

`ferman-bin/` holds the PKGBUILD and .SRCINFO for the `ferman-bin` AUR package,
which installs the release binary, man page and systemd unit.

To publish it, from an AUR account with an SSH key:

    git clone ssh://aur@aur.archlinux.org/ferman-bin.git
    cp packaging/aur/ferman-bin/PKGBUILD packaging/aur/ferman-bin/.SRCINFO ferman-bin/
    cd ferman-bin && git add PKGBUILD .SRCINFO && git commit -m "ferman-bin 0.5.0" && git push

For a new release, update `pkgver` and both `sha256sums` lines from the
release's `SHA256SUMS`, regenerate `.SRCINFO` with
`makepkg --printsrcinfo > .SRCINFO`, and push again.
