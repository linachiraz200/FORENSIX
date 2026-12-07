import json
from collections import Counter
from pathlib import Path

from fpdf import FPDF

from forensic.timeline import build_timeline_data


class ForensicPDF(FPDF):
    def header(self):
        if self.page_no() > 1:
            self.set_font("Helvetica", "B", 8)
            self.set_text_color(60, 185, 210)
            self.cell(0, 7, "FORENSIX  |  Investigation numérique", align="L")
            self.ln(9)

    def footer(self):
        self.set_y(-13)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120, 140, 155)
        self.cell(0, 8, f"Confidentiel - Page {self.page_no()}", align="C")


def safe_text(value):
    if value is None:
        return "Non disponible"
    text = str(value).replace("\x00", "")
    text = (text.replace("—", "--").replace("–", "-").replace("“", '"')
            .replace("”", '"').replace("’", "'").replace("‘", "'").replace("…", "..."))
    return text.replace("→", "->").encode("latin-1", errors="replace").decode("latin-1")


def french_status(value):
    return {
        "queued": "En attente",
        "running": "En cours",
        "completed": "Terminé",
        "completed_with_warnings": "Terminé avec des limitations",
        "failed": "Échec",
        "active": "Actif",
        "processed": "Traité",
    }.get(str(value or ""), str(value or "Non disponible"))


def french_stage(value):
    return {
        "queued": "En attente",
        "identify": "Identification",
        "integrity": "Calcul SHA-256",
        "prepare_ewf": "Préparation E01 temporaire",
        "partitions": "Analyse des partitions",
        "filesystem": "Indexation du système de fichiers",
        "complete": "Terminé",
        "error": "Erreur",
        "not available": "Non disponible",
    }.get(str(value or ""), str(value or "Non disponible"))


def french_confidence(value):
    return {"Low": "Faible", "Medium": "Moyenne", "High": "Élevée"}.get(
        str(value or ""), str(value or "Non évalué")
    )


def french_system_label(value):
    return {
        "operating_system": "Système d'exploitation",
        "computer_name": "Nom de l'ordinateur",
        "windows_version": "Version de Windows",
        "timezone": "Fuseau horaire",
        "file_system": "Système de fichiers",
        "volumes": "Volumes",
        "total_image_size": "Taille totale de l'image",
        "source_page": "Source",
    }.get(value, value.replace("_", " ").capitalize())


def french_artifact_category(value):
    return {
        "File system": "Système de fichiers",
        "Browser database (file presence)": "Base de navigateur (présence du fichier)",
        "Prefetch (file presence)": "Prefetch (présence du fichier)",
        "Registry hive (file presence)": "Ruche du Registre (présence du fichier)",
        "Potential persistence location (file presence)": "Emplacement potentiel de démarrage (présence du fichier)",
        "Recycle Bin (file presence)": "Corbeille (présence du fichier)",
        "Uncategorized": "Non catégorisé",
        "Filesystem creation metadata": "Création — métadonnées du système de fichiers",
        "Filesystem modification metadata": "Modification — métadonnées du système de fichiers",
        "Filesystem access metadata": "Accès — métadonnées du système de fichiers",
        "Création — métadonnées du système de fichiers": "Création — métadonnées du système de fichiers",
        "Modification — métadonnées du système de fichiers": "Modification — métadonnées du système de fichiers",
        "Accès — métadonnées du système de fichiers": "Accès — métadonnées du système de fichiers",
        "pytsk3 file-system metadata": "Métadonnées du système de fichiers (pytsk3)",
    }.get(str(value or ""), str(value or "Non catégorisé"))


def french_recorded_value(value):
    return {
        "Not decoded": "Non décodé",
        "Not recorded": "Non renseigné",
        "Uncategorised": "Non catégorisé",
        "Allocated": "Alloué",
        "Unallocated metadata": "Métadonnées désallouées",
        "file presence only": "Présence du fichier uniquement",
        "Disk image analysis": "Image disque — pipeline FORENSIX",
        "Disk image via pytsk3": "Image disque via pytsk3",
        "pytsk3 file-system metadata": "Métadonnées du système de fichiers (pytsk3)",
    }.get(str(value or ""), str(value or "Non disponible"))


def build_report(path, investigation, image, job, system, users, artefacts, timeline, custody,
                 integrity_checks, network_events, hypotheses, imported_documents,
                 whitelist_entries, documented_hypotheses=(), *, incident=None,
                 acquisitions=(), generated_at):
    report = ForensicPDF()
    report.set_auto_page_break(auto=True, margin=18)
    report.set_margins(18, 18, 18)
    report.set_title(f"Rapport d'analyse forensique - {investigation['id']}")
    report.set_author("FORENSIX")

    report.add_page()
    report.set_fill_color(7, 17, 31)
    report.rect(0, 0, 210, 297, style="F")
    report.set_y(43)
    report.set_text_color(71, 230, 154)
    report.set_font("Helvetica", "B", 13)
    report.cell(0, 10, "INVESTIGATION NUMÉRIQUE", align="C")
    report.ln(18)
    report.set_font("Helvetica", "B", 32)
    report.set_text_color(237, 247, 249)
    report.cell(0, 20, "FORENSIX", align="C")
    report.ln(13)
    report.set_font("Helvetica", "", 14)
    report.set_text_color(67, 185, 209)
    report.cell(0, 10, "Rapport d'analyse automatisée d'image", align="C")
    report.ln(32)
    report.set_draw_color(71, 230, 154)
    report.line(40, report.get_y(), 170, report.get_y())
    report.ln(16)
    report.set_text_color(237, 247, 249)
    report.set_font("Helvetica", "B", 12)
    report.cell(0, 8, f"Dossier : {safe_text(investigation['id'])}", align="C")
    report.ln(8)
    report.set_font("Helvetica", "", 10)
    report.cell(0, 8, f"Image source : {safe_text(image['original_filename'])}", align="C")
    report.ln(8)
    report.cell(0, 8, f"Généré le : {safe_text(generated_at)}", align="C")
    report.ln(15)
    report.set_text_color(230, 187, 88)
    report.set_font("Helvetica", "B", 10)
    report.multi_cell(0, 7, "Périmètre : les constats de ce rapport se limitent aux données réellement analysées par les outils disponibles. Les parseurs absents et les structures illisibles sont signalés comme limites.")

    report.add_page()
    heading(report, "1. Résumé de l'investigation")
    paragraph(report, f"Identifiant du dossier : {investigation['id']}")
    paragraph(report, f"État : {french_status(investigation['status'])}")
    paragraph(report, f"Image importée : {image['original_filename']}")
    paragraph(report, f"Format détecté : {image['image_format']}")
    paragraph(report, f"Taille du conteneur : {image['file_size']:,} octets")
    paragraph(report, f"SHA-256 du conteneur importé : {image['sha256'] or 'Traitement incomplet'}")
    paragraph(report, "Cette empreinte est calculée sur le fichier conteneur importé. Elle n'est comparée à une empreinte de référence que si celle-ci a été fournie séparément.")
    heading(report, "2. Incident et contexte consigné")
    paragraph(
        report,
        "Les informations ci-dessous proviennent de la fiche de l'investigation. "
        "Elles sont fournies ou consignées dans FORENSIX et ne sont pas présentées "
        "comme des données extraites de l'image.",
    )
    if incident:
        for label, key in (
            ("Identifiant d'incident", "incident_id"),
            ("Titre", "title"),
            ("Catégorie", "category"),
            ("Description", "description"),
            ("Signalé le", "reported_at"),
            ("Découvert le", "discovered_at"),
            ("Ordinateur concerné", "affected_computer"),
            ("Utilisateur déclarant", "reporting_user"),
            ("Priorité", "priority"),
            ("Statut", "status"),
            ("Enquêteur consigné", "investigator_name"),
            ("Notes", "notes"),
        ):
            paragraph(report, f"{label} : {incident[key] or 'Non renseigné'}")
    else:
        paragraph(report, "Aucune fiche d'incident n'est enregistrée pour cette investigation.")

    heading(report, "3. Acquisition et état du traitement")
    paragraph(report, f"Tâche : {french_status(job['status'])} — {job['message'] or ''}")
    try:
        processing_result = json.loads(job["result_json"] or "{}")
    except (TypeError, json.JSONDecodeError):
        processing_result = {}
    backend = processing_result.get("processing_backend")
    if backend and "pyewf" in backend:
        paragraph(report, "Méthode : lecture E01 par pyewf, développement en RAW temporaire puis indexation en lecture seule par pytsk3.")
    elif backend:
        paragraph(report, "Méthode : lecture de l'image RAW en lecture seule et indexation par pytsk3.")
    filesystem_result = processing_result.get("filesystem_analysis", {})
    if filesystem_result:
        paragraph(
            report,
            f"Systèmes de fichiers ouverts : {filesystem_result.get('filesystems_opened', 0)}; "
            f"entrées indexées : {filesystem_result.get('files_indexed', 0)}.",
        )
    if acquisitions:
        for index, item in enumerate(acquisitions, start=1):
            paragraph(report, f"Enregistrement d'acquisition {index}")
            paragraph(report, f"Fichier : {item['filename'] or 'Non renseigné'}")
            paragraph(report, f"Format : {item['file_format'] or 'Non renseigné'}")
            paragraph(report, f"Taille : {item['file_size'] if item['file_size'] is not None else 'Non renseignée'} octets")
            paragraph(report, f"SHA-256 : {item['sha256'] or 'Non calculé'}")
            paragraph(report, f"Date consignée : {item['acquisition_date'] or 'Non renseignée'}")
            paragraph(report, f"Outil : {item['tool'] or 'Non renseigné'}")
            paragraph(report, f"Méthode : {item['method'] or 'Non renseignée'}")
            paragraph(report, f"Statut : {item['status'] or 'Non renseigné'}")
    else:
        paragraph(report, "Aucun enregistrement distinct dans le registre des acquisitions. L'image analysée est une image importée; cela ne signifie pas qu'une acquisition physique a été réalisée par FORENSIX.")
    if job["tools_json"]:
        tools = json.loads(job["tools_json"])
        table(report, ["Bibliothèque ou outil", "Disponibilité"], [
            [name, "Disponible" if available else "Non détecté"] for name, available in tools.items()
        ])
    heading(report, "4. Identification du système")
    if system:
        paragraph(report, f"Source / provenance : {system['source_page'] or 'Non renseignée'}")
        for label in ("operating_system", "computer_name", "windows_version", "timezone",
                      "file_system", "volumes", "total_image_size", "source_page"):
            if label in system.keys():
                paragraph(report, f"{french_system_label(label)} : {system[label] or 'Non décodé'}")
        try:
            partitions = json.loads(system["disk_partitions"] or "[]")
        except (TypeError, json.JSONDecodeError):
            partitions = []
        if partitions:
            table(report, ["N°", "Table", "Nom", "Système de fichiers", "Décalage", "Taille"], [
                [item.get("index"), item.get("table"), item.get("name"),
                 item.get("filesystem"), item.get("start_offset"), item.get("size_bytes")]
                for item in partitions
            ])
    else:
        paragraph(report, "Les informations du système n'ont pas été décodées.")
    if users:
        heading(report, "Répertoires de profils observés")
        table(report, ["Nom du profil", "Chemin", "Interprétation", "Source"], [
            [item["username"], french_recorded_value(item["profile_path"]),
             french_recorded_value(item["account_type"]), french_recorded_value(item["source_page"])]
            for item in users
        ])
    heading(report, "5. Préservation et intégrité")
    paragraph(report, "L'image originale importée est conservée en lecture seule dans le stockage FORENSIX.")
    paragraph(report, "L'empreinte SHA-256 ci-dessus est calculée sur le conteneur importé.")
    if integrity_checks:
        table(report, ["Date", "SHA-256 calculé", "SHA-256 de référence", "Statut", "Source de référence"], [
            [item["verification_date"], item["calculated_sha256"] or item["recorded_sha256"],
             item["reference_sha256"] or "REFERENCE NOT AVAILABLE",
             item["comparison_status"], item["reference_source"] or item["investigator_name"]]
            for item in integrity_checks
        ])
    else:
        paragraph(report, "Comparaison : REFERENCE NOT AVAILABLE; aucune comparaison de référence n'est enregistrée.")
    paragraph(report, "L'importation d'une image existante ne signifie pas que FORENSIX a effectué l'acquisition physique initiale.")
    heading(report, "6. Analyse des artefacts")
    paragraph(report, f"Entrées indexées : {len(artefacts)}")
    if artefacts:
        table(report, ["ID de l'entrée", "Nom", "Chemin", "Catégorie", "État"], [
            [item["artefact_id"], item["name"], item["original_path"],
             french_artifact_category(item["category"]),
             french_recorded_value(item["evidence_status"])]
            for item in artefacts[:250]
        ])
        if len(artefacts) > 250:
            paragraph(report, f"Seules les 250 premières entrées sur {len(artefacts)} sont affichées dans ce PDF; l'export JSON/CSV contient les données complètes.")
    artifact_distribution_chart(report, artefacts)
    heading(report, "7. Chronologie")
    if timeline:
        table(report, ["Date UTC", "Type", "Entrée", "Catégorie d'horodatage"], [
            [f"{item['event_date']} {item['event_time']}",
             french_artifact_category(item["event_type"]), item["artefact"],
             french_artifact_category(item["timestamp_category"])]
            for item in timeline[:300]
        ])
    else:
        paragraph(report, "Aucun événement chronologique n'a été extrait par les outils disponibles.")
    timeline_diagram(report, timeline)
    heading(report, "8. Enregistrements réseau importés")
    if network_events:
        table(report, ["Horodatage", "IP source", "IP destination", "Protocole", "Port", "Domaine", "Source"], [
            [item["timestamp"], item["source_ip"], item["destination_ip"], item["protocol"],
             item["port"], item["domain"], item["source_page"]]
            for item in network_events[:300]
        ])
    else:
        paragraph(report, "Aucun journal réseau externe n'a été importé. Aucune activité réseau n'est déduite.")
    correlation_data = build_timeline_data(
        [dict(item) for item in timeline], [dict(item) for item in network_events]
    )
    heading(report, "9. Corrélations temporelles")
    paragraph(
        report,
        f"Fenêtre : ±{correlation_data['correlation_window_seconds']} secondes. "
        f"Paires temporellement proches : {len(correlation_data['correlations'])}."
    )
    if correlation_data["correlations"]:
        table(report, ["Événement système (UTC)", "Élément", "Événement réseau (UTC)",
                       "Points réseau", "Écart (s)", "Interprétation"], [
            [pair["filesystem_timestamp"], pair["filesystem_title"], pair["network_timestamp"],
             pair["network_title"], pair["difference_seconds"], pair["interpretation"]]
            for pair in correlation_data["correlations"][:100]
        ])
    else:
        paragraph(report, "Aucune paire temporelle avec fuseau exploitable n'a été identifiée dans la fenêtre configurée.")
    if correlation_data["correlations_truncated"]:
        paragraph(report, "La liste des corrélations est limitée à 5 000 paires; cette limite est atteinte.")
    if correlation_data["unplaced_network_events"]:
        paragraph(
            report,
            f"{correlation_data['unplaced_network_events']} événement(s) réseau sans fuseau explicite "
            "n'ont pas été positionnés ni corrélés."
        )
    paragraph(report, "Une proximité temporelle ne prouve ni relation ni causalité.")
    heading(report, "10. Chaîne de garde")
    if custody:
        table(report, ["Événement", "ID de preuve", "Date", "Action", "Personne consignatrice"], [
            [french_recorded_value(item["event_type"]), item["evidence_id"],
             item["event_time"], item["action"], item["investigator_name"]]
            for item in custody
        ])
    else:
        paragraph(report, "Aucun événement documenté de chaîne de garde n'a été fourni. Aucun événement ni intervenant n'est déduit.")
    heading(report, "11. Hypothèses fondées sur les éléments observés")
    if hypotheses:
        for item in hypotheses:
            paragraph(report, f"Hypothèse : {item['title']}")
            paragraph(report, f"Description : {item['description']}")
            supporting = ", ".join(
                safe_text(evidence.get("name") or evidence.get("artifact_id") or evidence.get("event_id"))
                for evidence in item["supporting_evidence"]
            )
            contradicting = ", ".join(
                safe_text(evidence) for evidence in item["contradictory_evidence"]
            )
            paragraph(report, f"Éléments à l'appui : {supporting or 'Aucun élément positif enregistré'}")
            paragraph(report, f"Éléments contradictoires : {contradicting or 'Aucun élément contradictoire identifié par les parseurs exécutés'}")
            paragraph(report, f"Niveau de confiance : {french_confidence(item['confidence'])}")
            paragraph(report, f"Justification : {item['confidence_justification']}")
            paragraph(report, f"Informations manquantes : {', '.join(item['missing_information']) or 'Non renseignées'}")
            paragraph(report, f"Explications alternatives : {', '.join(item['alternative_explanations']) or 'Non renseignées'}")
    else:
        paragraph(report, "Aucune hypothèse fondée sur les éléments observés n'a pu être générée à partir des entrées extraites.")
    if documented_hypotheses:
        heading(report, "Hypothèses issues de documents externes (non extraites de l'image)")
        paragraph(
            report,
            "Les notes historiques suivantes proviennent des documents du dossier. Elles ne sont "
            "pas présentées comme des constats extraits ou confirmés par l'analyse de l'image active."
        )
        for item in documented_hypotheses:
            paragraph(report, f"{item['title']} : {item['description']}")
            paragraph(report, f"Note de source : {item['supporting_evidence'] or 'Aucun élément à l’appui consigné'}")
    heading(report, "12. Interprétation et limites")
    paragraph(report, "La présence d'un fichier ne prouve ni téléchargement, ni accès utilisateur, ni exécution, ni persistance, ni intention, ni causalité.")
    paragraph(report, "Les horodatages du système de fichiers sont présentés comme métadonnées et ne sont pas confondus avec des événements d'exécution ou réseau.")
    paragraph(report, "L'historique du navigateur, les valeurs du Registre, la récupération de fichiers supprimés et les preuves d'exécution nécessitent les parseurs correspondants. En leur absence, aucune conclusion positive n'est formulée.")
    paragraph(report, f"Note du pipeline : {job['message'] or 'Aucun message de fin.'}")
    for warning in processing_result.get("warnings", []):
        paragraph(report, f"Limitation détectée : {warning}")
    if job["error"]:
        paragraph(report, f"Erreur de traitement : {job['error']}")
    if imported_documents:
        heading(report, "Documents complémentaires")
        table(report, ["Nom du fichier", "Type", "État de l'analyse", "Notes"], [
            [item["original_filename"], item["document_type"], item["extraction_status"], item["notes"]]
            for item in imported_documents
        ])
    if whitelist_entries:
        paragraph(report, f"Entrées de liste blanche importées : {len(whitelist_entries)}. La comparaison des fichiers de l'image n'est pas disponible tant que leurs empreintes individuelles ne sont pas extraites.")
    heading(report, "13. Conclusion fondée sur les résultats")
    if job["status"] == "failed":
        paragraph(report, "Le traitement de l'image est en échec. Les données présentes dans le dossier ne permettent pas de tirer une conclusion complète sur son contenu.")
    else:
        paragraph(
            report,
            f"Pour l'investigation {investigation['id']}, le pipeline a consigné "
            f"{len(artefacts)} entrée(s) d'analyse et {len(timeline)} événement(s) chronologique(s).",
        )
        if hypotheses:
            paragraph(report, "Les éléments suivants sont des hypothèses descriptives générées à partir des artefacts et horodatages disponibles; ils ne constituent pas une attribution ni une preuve de causalité.")
            for item in hypotheses[:5]:
                supporting = ", ".join(
                    safe_text(evidence.get("name") or evidence.get("artifact_id") or evidence.get("event_id"))
                    for evidence in item["supporting_evidence"][:5]
                )
                paragraph(
                    report,
                    f"{item['title']} — confiance {french_confidence(item['confidence'])}. "
                    f"Éléments associés : {supporting or 'aucun élément positif consigné'}. "
                    f"Justification : {item['confidence_justification']}",
                )
        else:
            paragraph(report, "Aucune hypothèse automatisée n'a été produite à partir des données extraites.")
    paragraph(
        report,
        "La présence d'un fichier ou la proximité d'horodatages ne démontre à elle seule "
        "ni téléchargement, ni exécution, ni persistance, ni intention, ni causalité. "
        "Les conclusions restent limitées aux sources et parseurs effectivement disponibles.",
    )
    heading(report, "14. Recommandations")
    paragraph(report, "Vérifier la disponibilité de pytsk3 et pyewf dans l'environnement avant l'analyse des systèmes de fichiers ou des images E01; les exécutables Sleuth Kit restent facultatifs pour le pipeline actuel.")
    paragraph(report, "Préserver l'image source, comparer indépendamment ses empreintes à une référence autorisée et réserver toute analyse approfondie du contenu à une copie de travail documentée.")

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    report.output(str(path))


def heading(report, title):
    report.ln(4)
    report.set_text_color(67, 185, 209)
    report.set_font("Helvetica", "B", 14)
    report.multi_cell(0, 8, safe_text(title))
    report.set_draw_color(27, 56, 81)
    report.line(report.get_x(), report.get_y(), 192, report.get_y())
    report.ln(3)


def paragraph(report, text):
    report.set_text_color(35, 48, 61)
    report.set_font("Helvetica", "", 9)
    report.multi_cell(0, 5, safe_text(text))
    report.ln(1)


def table(report, headers, rows):
    report.set_font("Helvetica", "B", 7)
    report.set_fill_color(13, 35, 55)
    report.set_text_color(71, 230, 154)
    widths = [174 / len(headers)] * len(headers)
    for index, title in enumerate(headers):
        report.cell(widths[index], 7, safe_text(title)[:35], border=1, fill=True)
    report.ln()
    report.set_font("Helvetica", "", 6)
    report.set_text_color(35, 48, 61)
    for row in rows:
        if report.get_y() > 265:
            report.add_page()
        for index, value in enumerate(row):
            text = safe_text(value)
            report.cell(widths[index], 7, text[:90], border=1)
        report.ln()
    report.ln(3)


def artifact_distribution_chart(report, artefacts):
    report.add_page()
    heading(report, "Répartition des entrées observées par catégorie")
    counts = Counter(french_artifact_category(item["category"]) for item in artefacts)
    if not counts:
        paragraph(report, "Aucune catégorie n'a été extraite; aucune donnée n'est disponible pour le graphique.")
        return
    max_count = max(counts.values())
    for category, count in counts.most_common(12):
        if report.get_y() > 265:
            report.add_page()
        y = report.get_y()
        report.set_font("Helvetica", "", 8)
        report.set_text_color(35, 48, 61)
        report.cell(52, 8, safe_text(category)[:30])
        bar_x = report.get_x()
        bar_width = max(1, 105 * count / max_count)
        report.set_fill_color(67, 185, 209)
        report.rect(bar_x, y + 2, bar_width, 4, style="F")
        report.set_xy(min(bar_x + bar_width + 2, 185), y)
        report.cell(12, 8, str(count))
        report.set_y(y + 9)
    paragraph(report, "Les nombres regroupent uniquement les entrées par catégorie enregistrée; ils ne démontrent ni relation, ni exécution, ni causalité.")


def timeline_diagram(report, timeline):
    report.add_page()
    heading(report, "Chronologie extraite (horodatages des sources)")
    events = sorted(
        timeline,
        key=lambda item: (item["event_date"] or "", item["event_time"] or ""),
    )
    if not events:
        paragraph(report, "Aucun événement horodaté n'a été extrait; aucune chronologie n'est déduite.")
        return
    for event in events[:30]:
        if report.get_y() > 265:
            report.add_page()
        y = report.get_y()
        report.set_draw_color(67, 185, 209)
        report.set_fill_color(71, 230, 154)
        report.ellipse(19, y + 1, 5, 5, style="F")
        report.set_xy(30, y)
        report.set_font("Helvetica", "B", 8)
        report.cell(0, 5, safe_text(f"{event['event_date']} {event['event_time']}"))
        report.set_xy(30, y + 5)
        report.set_font("Helvetica", "", 8)
        report.multi_cell(0, 4, safe_text(event["artefact"])[:180])
        report.set_x(30)
        report.set_font("Helvetica", "I", 6)
        report.cell(
            0, 4,
            safe_text(
                f"{french_artifact_category(event['event_type'])} · "
                f"{french_artifact_category(event['timestamp_category'])} · "
                f"{french_artifact_category(event['event_source'])}"
            )[:180],
        )
        event_end = report.get_y() + 8
        report.line(21.5, y + 4, 21.5, event_end - 2)
        report.set_y(event_end)
    if len(events) > 30:
        paragraph(report, f"Seuls les 30 premiers événements sur {len(events)} sont représentés; l'export CSV contient la liste complète.")
    paragraph(report, "L'ordre des horodatages est descriptif; il ne prouve ni action d'un utilisateur, ni exécution, ni causalité.")
