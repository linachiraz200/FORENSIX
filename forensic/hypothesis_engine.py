from collections import defaultdict


_OBSERVATION_RULES = {
    "Browser database (file presence)": {
        "title": "Base de navigateur disponible pour examen",
        "description": "Des fichiers de base de données associés à un navigateur ont été repérés. Leur contenu n'a pas été analysé : aucun historique ou téléchargement n'est établi.",
        "missing": ["Analyser la base et vérifier son intégrité ainsi que le profil auquel elle appartient."],
        "alternatives": ["La base peut correspondre à un profil inutilisé ou à des données habituelles du navigateur."],
    },
    "Prefetch (file presence)": {
        "title": "Fichiers Prefetch disponibles pour examen",
        "description": "Des fichiers portant l'extension Prefetch sont présents. Leur présence seule ne prouve pas l'exécution d'un programme.",
        "missing": ["Décoder leur contenu et le corroborer avec des traces d'exécution indépendantes."],
        "alternatives": ["Les fichiers peuvent être anciens, copiés ou associés à une activité normale du système."],
    },
    "Registry hive (file presence)": {
        "title": "Ruches du Registre Windows disponibles pour examen",
        "description": "Des fichiers de ruche ont été repérés, mais leurs valeurs et leur historique n'ont pas été décodés.",
        "missing": ["Analyser les ruches avec un parseur compatible et vérifier les horodatages."],
        "alternatives": ["Les ruches peuvent refléter la configuration normale du système."],
    },
    "Potential persistence location (file presence)": {
        "title": "Fichier présent dans un emplacement associé au démarrage",
        "description": "Un fichier a été trouvé dans un chemin souvent associé au démarrage ou aux tâches planifiées. Sa fonction et son activation sont inconnues.",
        "missing": ["Examiner le fichier, la configuration de la tâche, les références du Registre et les traces d'exécution."],
        "alternatives": ["Le fichier peut appartenir à un logiciel légitime, être inactif ou faire partie du système."],
    },
    "Recycle Bin (file presence)": {
        "title": "Éléments associés à la Corbeille présents",
        "description": "Des entrées liées à la Corbeille ont été observées. Leur présence seule n'établit ni la date de suppression, ni le chemin d'origine, ni le contenu.",
        "missing": ["Décoder les métadonnées et le contenu associés, lorsqu'ils sont disponibles."],
        "alternatives": ["Ces éléments peuvent résulter d'un nettoyage habituel ou d'une maintenance du système."],
    },
}


def generate_hypotheses(artifacts, timeline_events=()):
    grouped = defaultdict(list)
    for artifact in artifacts:
        category = artifact.get("category") or ""
        if category in _OBSERVATION_RULES:
            grouped[category].append(artifact)
        if "unallocated" in (artifact.get("evidence_status") or "").lower():
            grouped["Unallocated metadata"].append(artifact)

    hypotheses = []
    for category, items in grouped.items():
        if category == "Unallocated metadata":
            rule = {
                "title": "Des métadonnées non allouées peuvent être examinées",
                "description": "Le parseur a marqué des entrées comme métadonnées non allouées. Cela ne confirme ni la récupération du contenu ni la cause de cet état.",
                "missing": ["Tenter une récupération validée sur une copie de travail documentée et comparer le contenu aux métadonnées."],
                "alternatives": ["L'entrée peut provenir d'une suppression ordinaire, de métadonnées réutilisées ou d'un résidu du parseur."],
            }
        else:
            rule = _OBSERVATION_RULES[category]
        evidence = [
            {
                "record_id": item.get("id"),
                "artifact_id": item.get("artefact_id"),
                "name": item.get("name"),
                "path": item.get("original_path"),
                "source": item.get("source"),
                "evidence_status": item.get("evidence_status"),
            }
            for item in items[:50]
        ]
        hypotheses.append({
            "id": f"observation-{len(hypotheses) + 1}",
            "title": rule["title"],
            "description": rule["description"],
            "supporting_evidence": evidence,
            "contradictory_evidence": [],
            "associated_artifact_ids": [item.get("id") for item in items if item.get("id") is not None],
            "confidence": "Faible",
            "confidence_justification": (
                "Évaluation fondée uniquement sur les métadonnées du système de fichiers ou le chemin; "
                "aucun contenu n'a été décodé pour justifier une confiance supérieure."
            ),
            "missing_information": rule["missing"],
            "alternative_explanations": rule["alternatives"],
        })

    modified_count = sum(
        1 for event in timeline_events
        if "modification" in (event.get("timestamp_category") or "").lower()
    )
    if modified_count:
        hypotheses.append({
            "id": f"observation-{len(hypotheses) + 1}",
            "title": "Des horodatages de modification sont disponibles",
            "description": (
                f"{modified_count} horodatage(s) de modification ont été extraits. Ils décrivent "
                "les heures enregistrées par le système de fichiers, pas l'auteur ni la raison du changement."
            ),
            "supporting_evidence": [{
                "event_id": event.get("id"),
                "name": event.get("artefact"),
                "timestamp": f"{event.get('event_date')} {event.get('event_time')}",
                "source": event.get("event_source"),
            } for event in timeline_events
                if "modification" in (event.get("timestamp_category") or "").lower()][:50],
            "contradictory_evidence": [],
            "associated_artifact_ids": [],
            "confidence": "Faible",
            "confidence_justification": (
                "Seuls les horodatages du système de fichiers sont disponibles; l'auteur et le contexte "
                "causal ne sont pas établis."
            ),
            "missing_information": [
                "Corroborer avec des artefacts d'application, de navigateur, du Registre et d'exécution décodés."
            ],
            "alternative_explanations": [
                "Modification par un utilisateur, activité d'application, maintenance, copie ou conservation des horodatages."
            ],
        })

    return hypotheses
