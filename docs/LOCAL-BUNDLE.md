# Host-specific development bundle

After completing the [source setup](../README.md), choose a new, nonexistent destination. Run from the repository root:

```sh
/usr/bin/python3 -B packaging/build-local-bundle.py ./dist/local-bundle
./dist/local-bundle/quickshare-linux --help
./dist/local-bundle/quickshare-linux --demo
```

The builder copies source, notices and pinned virtual-environment packages. It requires the same system Python and GTK libraries as the build host. Native extensions are architecture- and ABI-specific. Do not redistribute a development bundle as a portable binary. The desktop shortcuts and KDE plugin are installed separately.
