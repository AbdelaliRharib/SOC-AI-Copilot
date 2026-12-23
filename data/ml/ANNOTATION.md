# Annotation manuelle de `labels.csv`

La colonne `label` est vide. Remplissez-la à la main.

Valeurs attendues :

- `1` : l'alerte correspond à une activité malveillante / d'attaque
- `0` : l'alerte est bénigne ou un faux positif

Ne modifiez pas les autres colonnes. N'utilisez pas de règle automatique pour remplir `label`.

Le split est déjà fixé par dataset dans `split.json` :

- `train` : uniquement pour l'entraînement, après annotation
- `test` : uniquement pour l'évaluation, après annotation

Les 3 scénarios de démo (`incident_mimikatz`, `incident_psexec`, `benign_background`) ne font pas partie de ce fichier.
