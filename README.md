# Loglyzer

Un analyseur de logs en ligne de commande qui extrait des statistiques depuis des fichiers de logs.

## Compilation

```bash
cargo build --release
```

## Commandes de test

```bash
# aide
cargo run -- --help

# analyse basique
cargo run -- sample.log

# seulement les erreurs
cargo run -- sample.log --errors-only

# format JSON
cargo run -- sample.log --format json

# format CSV
cargo run -- sample.log --format csv

# top 3 erreurs
cargo run -- sample.log --top 3

# rechercher "Database"
cargo run -- sample.log --search "Database"

# recherche + CSV + sauvegarde
cargo run -- sample.log --search "Database" --format csv > results.csv

# mode verbose
cargo run -- sample.log --verbose

# combinaison : erreurs + JSON
cargo run -- sample.log --errors-only --format json
```

