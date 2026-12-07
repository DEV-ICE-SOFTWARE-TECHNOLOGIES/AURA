# AURA Online Hub Registry

Auto-synced · **1** active project(s).

| Project | Template | Release | Size | Package |
| :--- | :--- | :--- | ---: | :--- |
| [DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA) | `runtime` | `V261201` | 1.2 MB | [AURA-Universal-Installer-arm64.zip](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest/download/AURA-Universal-Installer-arm64.zip) |

## Register Your AURA Project

Add the topic `aura-installer` (or `aura-module`) to your public GitHub repository and package your releases with:

```yaml
- uses: DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main
  with:
    source_dir: .
    template: module
    output_zip: dist/my-aura-module.zip
```
