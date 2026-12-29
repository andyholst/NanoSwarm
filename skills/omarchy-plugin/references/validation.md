# Omarchy plugin validation

Use the repository Makefile targets so commands run through Dagger:

```sh
make test
make lint
make omarchy-plugin-validation
make package
make install INSTALL_ROOT=/path/to/install/root
```

After installing a plugin, verify discovery and enablement:

```sh
omarchy-shell shell rescanPlugins
omarchy plugin list --json
```

Do not push directly to `main` or merge without user approval.
