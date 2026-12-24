# SOC-AI Copilot

Copilote SOC local capable d'ingérer des journaux et des alertes JSON/CSV, de prioriser les alertes, de regrouper les événements, de retrouver des techniques MITRE ATT&CK et de rattacher des preuves. Le résumé produit par le LLM local est un brouillon : il n'est pas fiable comme rapport d'incident et doit être vérifié par l'analyste avec les preuves.

## Fonctionnalités

- Parser de journaux JSON (OTRF NDJSON) et CSV
- Parser de deux formats d'alertes : JSON et CSV SIEM
- Détection par règles, regroupement et chronologie
- Triage baseline, Random Forest et XGBoost
- Retrieval MITRE ATT&CK (STIX + FAISS)
- Embeddings + RAG MITRE, résumé par LLM local Ollama (obligatoire)
- Garde-fou : aucune citation d'événement, IP ou technique inventée
- Validation humaine des alertes et du rapport
- Export Markdown, PDF et JSON des preuves, bloqué tant que le rapport n'est pas validé

La validation humaine bloque le téléchargement. Elle ne corrige pas le texte du résumé à elle seule.

## Installation

Prérequis : Python 3.12, Git, Git LFS et Ollama.

1. Installer Git LFS : [https://git-lfs.com](https://git-lfs.com)
2. Installer Ollama : [https://ollama.com](https://ollama.com)
3. Cloner le dépôt, créer l'environnement, puis préparer les données.

```powershell
git lfs install
git clone https://github.com/AbdelaliRharib/SOC-AI-Copilot.git
cd SOC-AI-Copilot
git lfs pull
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/setup_data.py
```

Les modèles Random Forest et XGBoost, `labels.csv`, `split.json` et le corpus ML sont déjà dans le dépôt. Ne pas les réentraîner. `setup_data.py` télécharge MITRE ATT&CK STIX, prépare les 3 scénarios et construit l'index. Si les modèles sont gelés, il ne lance aucun réentraînement.

Git LFS est obligatoire : le fichier `data/ml/corpus/nextron_win2022_evtx.jsonl` dépasse 100 Mo. Sans `git lfs pull`, ce fichier reste un pointeur et `scripts/evaluate.py` échoue.

### Ollama (obligatoire)

Ollama n'a pas besoin d'entraînement. Il exécute un modèle déjà entraîné, en local. Après installation, dans un terminal séparé :

```powershell
ollama pull llama3.2
ollama pull nomic-embed-text
ollama serve
```

Sans Ollama, l'analyse GenAI est refusée. Le résumé extractif ne sert qu'à contrôler les citations du LLM.

Les embeddings RAG passent d'abord par Ollama (`nomic-embed-text`). Laissez `ollama serve` actif pendant le lancement, les tests et l'évaluation GenAI.

## Lancement

Terminal 1 :

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.api.main:app --reload --port 8000
```

Terminal 2 :

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run app/ui/streamlit_app.py
```

Ouvrir `http://127.0.0.1:8501`. Deux parcours d'injection existent :

1. Cliquer **Analyser** sous l'un des trois scénarios.
2. Ou charger un fichier JSON/JSONL/CSV dans **Charger un fichier JSON / CSV**, puis **Analyser le fichier**.

Pour un fichier de journaux, le copilote détecte le format et génère les alertes. Pour un fichier d'alertes, ajoutez aussi les journaux associés afin de rattacher les preuves. Exemples : `data/scenarios/benign_background/logs.json` et `data/scenarios/incident_mimikatz/alerts.json` + `logs.json`.

## Soutenance

1. `incident_mimikatz` : vol d'identifiants LSASS (T1003.001)
2. `incident_psexec` : mouvement latéral PsExec (T1021)
3. `benign_background` : activité de fond, contrôle négatif

Parcours :

```powershell
python scripts/run_soutenance.py
python scripts/evaluate.py
python scripts/evaluate_genai.py --tag apres_correction
```

S'appuyer sur le triage, la chronologie et les preuves retenues. Montrer aussi un exemple de phrase non soutenue : cela prouve que le résumé a été évalué.

Phrase de soutenance ML :

> Sur 52 alertes de test, RF et XGBoost obtiennent un F1 de 0,94 contre 0,47 pour les règles. Ce résultat porte sur le triage d'un petit jeu, avec des features liées aux règles ; il ne mesure pas la détection en conditions réelles.

Phrase de soutenance GenAI :

> D'après l'annotation manuelle, seules 12 phrases évaluées sur 64 sont soutenues par les preuves citées après correction, contre 7 sur 41 avant. Le résumé du LLM local n'est pas fiable comme rapport d'incident : il reste un brouillon, à vérifier par l'analyste.

## Évaluation

`scripts/evaluate.py` évalue uniquement le triage ML sur le split test annoté. Il ne réentraîne jamais. Résultats conservés dans `reports/evaluation.json`.

`scripts/evaluate_genai.py` est séparé : il vérifie d'abord les hash SHA256 des modèles gelés, lance les 3 scénarios de démo, puis exporte pour chaque scénario un CSV des phrases du résumé. `--tag` écrit dans un sous-dossier pour ne pas écraser les CSV déjà annotés. La colonne `soutenue` est annotée à la main (`1` / `0` / `NA`).

### Triage ML (split test, 52 alertes)

| Méthode | Précision | Rappel | F1 | Precision@5 | Precision@10 |
|---|---:|---:|---:|---:|---:|
| Règles | 0,31 | 0,94 | 0,47 | 0,40 | 0,20 |
| Random Forest | 1,00 | 0,88 | 0,94 | 1,00 | 1,00 |
| XGBoost | 1,00 | 0,88 | 0,94 | 1,00 | 1,00 |

RF et XGBoost : 2 faux négatifs, 0 faux positif. Les 13 alertes Nextron du test sont toutes des faux positifs pour les règles, et aucun pour RF/XGBoost.

Precision@k trie les alertes par score décroissant avec un tri stable (`numpy.argsort`, `kind="mergesort"`). En cas d'ex æquo, l'ordre d'origine du split test est conservé. Pour les règles, 29 alertes sont à 0,99 avec des labels mélangés, donc le départage compte. Pour RF et XGBoost, toutes les alertes du score maximal du top 10 sont positives : Precision@5 et Precision@10 restent 1,00.

### GenAI, annotation manuelle

Formule : phrases soutenues / (1 + 0), NA exclus. Un `0` regroupe les phrases fausses, exagérées ou sans preuve qui les soutient : cela ne veut pas dire que toutes ces phrases sont fausses. Une phrase est annotée `1` si elle cite une preuve qui la soutient : un événement `E-`, ou une technique MITRE retrouvée dans le run et rattachée à des événements qui confirment l'affirmation. La seule présence d'un identifiant ne suffit pas.

| Scénario | Avant : taux | Avant : au moins un 0 | Après : taux | Après : au moins un 0 |
|---|---:|---|---:|---|
| incident_mimikatz | 2/15 = 0,133 | oui | 4/22 = 0,182 | oui |
| incident_psexec | 5/15 = 0,333 | oui | 7/22 = 0,318 | oui |
| benign_background | 0/11 = 0,000 | oui | 1/20 = 0,050 | oui |
| **Total** | **7/41 = 0,171** | **3/3** | **12/64 = 0,188** | **3/3** |

La correction (citation `E-` exigée par phrase factuelle) n'a pas amélioré la fiabilité de façon notable : 17 % puis 19 %. Les 3 rapports contiennent toujours au moins une phrase non soutenue. Le scénario bénin reste le point faible.

Latences de la démo GenAI (triage Random Forest, Ollama `llama3.2`) :

| Scénario | Avant | Après |
|---|---:|---:|
| incident_mimikatz | 32754,66 ms | 34147,18 ms |
| incident_psexec | 20235,53 ms | 16920,43 ms |
| benign_background | 11983,38 ms | 13447,41 ms |

Verdicts observés : `incident_probable` pour Mimikatz et PsExec, `activite_benigne` pour le fond.

Nombre de rapports inexacts (au moins une phrase annotée `0`) : **3/3 avant**, **3/3 après**.

Fidélité automatique des citations après correction : Mimikatz 0,867 ; PsExec 0,866 ; bénin 0,280. Formule du code : dénominateur = citations `E-` + techniques + IP + phrases factuelles sans `E-` ; fidélité = `1 - issues / dénominateur`. Avant correction, ce score automatique valait 1,00 sur les 3 rapports, alors que l'annotation manuelle montrait déjà 3 rapports inexacts. Ce score ne mesure pas si les phrases sont vraies. Seule l'annotation manuelle le fait.

CSV annotés :

- avant : `reports/genai/*_phrases.csv`
- après : `reports/genai/apres_correction/*_phrases.csv`

## Données

- OTRF Security Datasets : journaux de scénarios Windows
- MITRE ATT&CK STIX 2.1 : `enterprise-attack.json`

Le scénario bénin est une fenêtre d'événements de fond extraite d'une capture OTRF, car le dépôt actuel n'expose pas de dossier `benign` dédié.

Les scénarios sont fournis en JSON et CSV. Si un fichier JSON est illisible, le copilote bascule automatiquement sur le CSV équivalent.

Pour ajouter un autre dataset :

```powershell
python scripts/download_otrf.py --relative atomic/windows/discovery/host/empire_shell_net_localgroup_administrators.zip
```

## Docker (facultatif)

```powershell
docker compose up --build
```

Ollama doit tourner sur l'hôte (`host.docker.internal:11434`). Docker reste facultatif.

## Tests

Ollama doit déjà tourner, avec `nomic-embed-text`, car un test RAG utilise les embeddings.

```powershell
.\.venv\Scripts\Activate.ps1
pytest -q
```

## Limites

- Aucune fuite directe d'hôte, de canal ou de dataset n'apparaît dans les features, mais le modèle reste fragile.
- Dépendance aux règles : les labels sont indépendants, mais les features ne le sont pas. Le ML filtre les alertes des règles, il ne détecte pas seul.
- Raccourci probable : `title_len` indique surtout quelle règle a déclenché. Son poids élevé risque de ne pas se généraliser.
- Contexte manquant : `taskmgr.exe` (attaque) et `svchost.exe` (bénin) accédant à LSASS donnent le même vecteur. Le modèle ne peut pas les distinguer, ce qui explique au moins le raté `L-00067`.
- Les features n'ont pas été corrigées après observation du test. Réévaluer ensuite sur le même test fausserait le score.
- Pistes d'amélioration, à valider sur de nouvelles données : processus source et `GrantedAccess`.
- RAG limité à ATT&CK Enterprise
- Le résumé LLM local n'est pas fiable comme rapport d'incident. L'annotation manuelle montre surtout des phrases fausses, exagérées ou sans preuve citée.
- Un `0` d'annotation ne signifie pas que la phrase est forcément fausse : il couvre aussi l'exagération et l'absence de preuve.
- La fidélité automatique des citations ne remplace pas la relecture humaine.
- La validation humaine bloque le téléchargement, mais ne réécrit pas le résumé.
- Qualité du résumé dépend du modèle Ollama local, obligatoire pour la partie GenAI
- Scénario bénin construit à partir du bruit de fond OTRF
- Pas de corrélation PCAP dans le MVP
