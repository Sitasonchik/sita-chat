# Optional fonts

The application optionally loads `MesloLGS NF Regular.ttf` from this directory.
If absent, it uses ImGui's default font. The default font does not provide the
same Cyrillic coverage.

Before committing or distributing a font, verify its exact upstream source and
redistribution license, include the required license text, and then update the
font exclusion in `.gitignore`. Do not assume all patched font builds have
identical licensing requirements.
