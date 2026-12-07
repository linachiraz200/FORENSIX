from bisect import bisect_left, bisect_right
from datetime import datetime, timezone


CORRELATION_WINDOW_SECONDS = 300
MAX_CORRELATION_PAIRS = 5000


def parse_aware_timestamp(value):
    if not value:
        return None
    text = str(value).strip()
    if text.endswith(" UTC"):
        text = f"{text[:-4]}+00:00"
    elif text.endswith(" GMT"):
        text = f"{text[:-4]}+00:00"
    elif text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def filesystem_event_timestamp(event):
    date = event.get("event_date")
    time = event.get("event_time")
    if not date or not time:
        return None
    return parse_aware_timestamp(f"{date}T{time}")


def timestamp_label(event):
    category = (
        event.get("timestamp_category") or event.get("event_type")
        or "Métadonnées du système de fichiers"
    )
    normalized = category.lower()
    if "creation" in normalized or "création" in normalized or "created" in normalized:
        return "Fichier créé"
    if "modification" in normalized or "modified" in normalized:
        return "Fichier modifié"
    if "access" in normalized or "accès" in normalized or "consult" in normalized:
        return "Fichier consulté"
    return category


def build_timeline_data(filesystem_events, network_events,
                        window_seconds=CORRELATION_WINDOW_SECONDS,
                        max_pairs=MAX_CORRELATION_PAIRS):
    points = []
    filesystem_points = []
    network_points = []
    unplaced_network_events = 0
    unplaced_timeline_events = []

    for event in filesystem_events:
        timestamp = filesystem_event_timestamp(event)
        if timestamp is None:
            raw_timestamp = " ".join(
                str(value).strip()
                for value in (event.get("event_date"), event.get("event_time"))
                if value
            )
            if raw_timestamp:
                unplaced_timeline_events.append({
                    "id": f"fs-{event['id']}",
                    "source_id": event["id"],
                    "source_type": (
                        "autopsy" if (event.get("event_source") or "").startswith("Autopsy CSV:")
                        else "filesystem"
                    ),
                    "timestamp_raw": raw_timestamp,
                    "date_group": str(event.get("event_date") or "Date non fournie"),
                    "title": event.get("artefact") or "Élément sans nom",
                    "category": (
                        event.get("timestamp_category") or event.get("event_type")
                        or "Type d'événement non fourni"
                    ),
                    "source": event.get("event_source") or "Source non documentée",
                    "source_file": event.get("source_label") or event.get("source_page") or "",
                    "details": event.get("interpretation") or "",
                })
            continue
        point = {
            "id": f"fs-{event['id']}",
            "source_id": event["id"],
            "timestamp": timestamp.isoformat(),
            "timestamp_ms": int(timestamp.timestamp() * 1000),
            "source_type": (
                "autopsy" if (event.get("event_source") or "").startswith("Autopsy CSV:")
                else "filesystem"
            ),
            "title": event.get("artefact") or "Élément sans nom",
            "category": timestamp_label(event),
            "timestamp_category": (
                event.get("timestamp_category") or event.get("event_type")
                or "Métadonnées du système de fichiers"
            ),
            "source": event.get("event_source") or "Métadonnées de l'image disque",
            "source_file": event.get("source_label") or event.get("source_page") or "",
            "details": event.get("interpretation") or "",
            "is_access_time": "access" in (event.get("timestamp_category") or "").lower(),
        }
        points.append(point)
        filesystem_points.append(point)

    for event in network_events:
        timestamp = parse_aware_timestamp(event.get("timestamp"))
        if timestamp is None:
            unplaced_network_events += 1
            continue
        point = {
            "id": f"net-{event['id']}",
            "source_id": event["id"],
            "timestamp": timestamp.isoformat(),
            "timestamp_ms": int(timestamp.timestamp() * 1000),
            "source_type": "network",
            "title": f"{event.get('source_ip') or '?'} → {event.get('destination_ip') or '?'}",
            "category": "Journal réseau importé",
            "source": event.get("source_page") or "Journal réseau externe",
            "details": "Horodatage de la source importée, présenté séparément des métadonnées du système de fichiers.",
            "is_access_time": False,
        }
        points.append(point)
        network_points.append(point)

    points.sort(key=lambda point: point["timestamp_ms"])
    filesystem_points.sort(key=lambda point: point["timestamp_ms"])
    network_points.sort(key=lambda point: point["timestamp_ms"])

    filesystem_times = [point["timestamp_ms"] for point in filesystem_points]
    window_ms = window_seconds * 1000
    correlations = []
    truncated = False
    for network_point in network_points:
        center = network_point["timestamp_ms"]
        start = bisect_left(filesystem_times, center - window_ms)
        end = bisect_right(filesystem_times, center + window_ms)
        for filesystem_point in filesystem_points[start:end]:
            if len(correlations) >= max_pairs:
                truncated = True
                break
            correlations.append({
                "filesystem_event_id": filesystem_point["source_id"],
                "network_event_id": network_point["source_id"],
                "filesystem_title": filesystem_point["title"],
                "filesystem_category": filesystem_point["category"],
                "filesystem_timestamp": filesystem_point["timestamp"],
                "network_title": network_point["title"],
                "network_source": network_point["source"],
                "network_timestamp": network_point["timestamp"],
                "difference_seconds": round(abs(
                    filesystem_point["timestamp_ms"] - center
                ) / 1000, 3),
                "window_seconds": window_seconds,
                "interpretation": "Proximité temporelle uniquement; aucun lien causal n'est établi.",
            })
        if truncated:
            break

    return {
        "events": points,
        "unplaced_timeline_events": unplaced_timeline_events,
        "correlations": correlations,
        "correlation_window_seconds": window_seconds,
        "correlations_truncated": truncated,
        "unplaced_network_events": unplaced_network_events,
    }
