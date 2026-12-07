document.addEventListener("DOMContentLoaded", () => {
  const recordedChecks = window.forensixIntegrityRecords || [];
  const latestCalculation = recordedChecks.find(item => item.calculated_sha256);
  if (latestCalculation) {
    const selection = document.querySelector(".stage-selection");
    const hashStep = document.querySelector(".stage-hash");
    const referenceStep = document.querySelector(".stage-reference");
    const resultStep = document.querySelector(".stage-result");
    if (selection) {
      selection.classList.add("step-ready");
      selection.querySelector(".step-state").textContent = "Sélectionné";
      document.getElementById("selectionState").textContent =
        `${latestCalculation.original_filename} · ${(Number(latestCalculation.file_size) || 0).toLocaleString()} octets`;
    }
    if (hashStep) {
      hashStep.classList.add("step-ready");
      hashStep.querySelector(".step-state").textContent = "Calcul terminé";
    }
    if (referenceStep) {
      const hasReference = Boolean(latestCalculation.reference_sha256);
      referenceStep.classList.toggle("step-ready", hasReference);
      referenceStep.querySelector(".step-state").textContent = hasReference ? "Fournie" : "Absente";
      document.getElementById("referenceState").textContent =
        hasReference ? "Référence fournie" : "Référence non disponible";
    }
    if (resultStep) {
      const state = latestCalculation.comparison_status || "NOT VERIFIED";
      resultStep.classList.add(
        state === "MATCH" ? "step-match" : state === "MISMATCH" ? "step-mismatch" : "step-pending"
      );
      resultStep.querySelector(".step-state").textContent = state;
      document.getElementById("resultState").textContent = state;
    }
  }

  const fileInput = document.getElementById("evidenceFile");
  const fileName = document.getElementById("selectedFileName");
  const selectionState = document.getElementById("selectionState");
  const referenceInput = document.getElementById("referenceHash");
  const referenceState = document.getElementById("referenceState");

  if (fileInput) {
    fileInput.addEventListener("change", () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      fileName.textContent = `${file.name} · ${formatFileSize(file.size)}`;
      selectionState.textContent = `${file.name} · ${formatFileSize(file.size)}`;
      document.querySelector(".stage-selection")?.classList.add("step-ready");
      document.querySelector(".stage-selection .step-state").textContent = "Sélectionné";
      document.querySelector(".stage-hash")?.classList.add("step-current");
    });
  }

  if (referenceInput) {
    referenceInput.addEventListener("input", () => {
      const reference = referenceInput.value.trim();
      const valid = /^[a-f0-9]{64}$/i.test(reference);
      referenceState.textContent = reference ? (valid ? "Référence saisie" : "Format SHA-256 invalide") : "Référence non fournie";
      const step = document.querySelector(".stage-reference");
      step?.classList.toggle("step-ready", valid);
      const state = step?.querySelector(".step-state");
      if (state) state.textContent = reference ? (valid ? "Saisie" : "Format invalide") : "À vérifier";
    });
  }

  const hashForm = document.getElementById("hashForm");
  if (hashForm) {
    hashForm.addEventListener("submit", event => {
      if (referenceInput.value.trim() && !/^[a-f0-9]{64}$/i.test(referenceInput.value.trim())) {
        event.preventDefault();
        referenceInput.setCustomValidity("Le SHA-256 doit comporter 64 caractères hexadécimaux.");
        referenceInput.reportValidity();
      } else {
        referenceInput.setCustomValidity("");
      }
    });
  }

  document.querySelectorAll(".custody-node").forEach(node => {
    node.addEventListener("click", () => {
      const records = (window.forensixCustodyEvents || {})[node.dataset.custodyType] || [];
      document.querySelectorAll(".custody-node").forEach(item => item.classList.remove("selected"));
      node.classList.add("selected");
      renderCustodyDetails(node.dataset.custodyType, node.querySelector(".custody-node-title").textContent, records);
    });
  });
  document.querySelectorAll(".legacy-custody-record").forEach(button => {
    button.addEventListener("click", () => {
      const record = (window.forensixLegacyCustody || []).find(
        item => String(item.id) === String(button.dataset.legacyRecordId)
      );
      if (record) renderCustodyDetails("legacy", "Entrée historique non catégorisée", [record]);
    });
  });

  document.querySelectorAll(".integrity-view, .latest-result [data-integrity-id]").forEach(button => {
    button.addEventListener("click", () => showIntegrityDetails(button.dataset.integrityId));
  });

  const integritySearch = document.getElementById("integritySearch");
  const statusFilter = document.getElementById("integrityStatusFilter");
  const integrityRows = Array.from(document.querySelectorAll("#integrityTable tbody tr[data-status]"));
  const applyIntegrityFilters = () => {
    const term = (integritySearch?.value || "").trim().toLowerCase();
    const selectedStatus = statusFilter?.value || "";
    let visible = 0;
    integrityRows.forEach(row => {
      const matches = row.textContent.toLowerCase().includes(term) &&
        (!selectedStatus || row.dataset.status === selectedStatus);
      row.hidden = !matches;
      if (matches) visible++;
    });
    const count = document.getElementById("integrityCount");
    if (count) count.textContent = `${visible} enregistrement(s) affiché(s)`;
  };
  integritySearch?.addEventListener("input", applyIntegrityFilters);
  statusFilter?.addEventListener("change", applyIntegrityFilters);

  document.querySelectorAll("#integrityTable th[data-sort]").forEach(header => {
    header.tabIndex = 0;
    header.setAttribute("role", "button");
    const sortRows = () => {
      const tableBody = header.closest("table").querySelector("tbody");
      const index = Array.from(header.parentElement.children).indexOf(header);
      const direction = header.dataset.direction === "asc" ? "desc" : "asc";
      header.dataset.direction = direction;
      const rows = Array.from(tableBody.querySelectorAll("tr[data-status]"));
      rows.sort((a, b) => {
        const left = a.cells[index].textContent.trim().toLowerCase();
        const right = b.cells[index].textContent.trim().toLowerCase();
        if (header.dataset.sort === "date") {
          return (parseIntegrityDate(left) - parseIntegrityDate(right)) * (direction === "asc" ? 1 : -1);
        }
        return left.localeCompare(right, undefined, { numeric: true }) * (direction === "asc" ? 1 : -1);
      });
      rows.forEach(row => tableBody.appendChild(row));
    };
    header.addEventListener("click", sortRows);
    header.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        sortRows();
      }
    });
  });

  const search = document.getElementById("tableSearch");
  if (search) {
    search.addEventListener("input", () => {
      const term = search.value.toLowerCase();
      document.querySelectorAll(".searchable tbody tr").forEach(row => {
        row.style.display = row.textContent.toLowerCase().includes(term) ? "" : "none";
      });
    });
  }

  const artifactSearch = document.getElementById("artifactSearch");
  const artifactCards = Array.from(document.querySelectorAll(".artifact-search-card"));
  const artifactFilterState = document.getElementById("artifactFilterState");
  let selectedArtifactCategory = "";
  let selectedArtifactType = "";
  const applyArtifactFilters = () => {
    const term = (artifactSearch?.value || "").trim().toLowerCase();
    artifactCards.forEach(card => {
      const matches = card.dataset.search.toLowerCase().includes(term) &&
        (!selectedArtifactCategory || card.dataset.category === selectedArtifactCategory) &&
        (!selectedArtifactType || card.dataset.fileType === selectedArtifactType);
      card.hidden = !matches;
    });
    const active = selectedArtifactCategory || selectedArtifactType;
    if (artifactFilterState) {
      artifactFilterState.classList.toggle("d-none", !active);
      artifactFilterState.querySelector("span").textContent =
        selectedArtifactCategory ? artifactCategoryName(selectedArtifactCategory) : selectedArtifactType;
    }
  };
  artifactSearch?.addEventListener("input", applyArtifactFilters);
  document.getElementById("clearArtifactFilter")?.addEventListener("click", () => {
    selectedArtifactCategory = "";
    selectedArtifactType = "";
    applyArtifactFilters();
  });

  document.querySelectorAll(".analysis-tabs .tab").forEach(button => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".analysis-tabs .tab").forEach(tab => tab.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach(panel => panel.classList.add("d-none"));
      button.classList.add("active");
      document.getElementById(button.dataset.target)?.classList.remove("d-none");
    });
  });

  const artifactPalette = ["#47e69a", "#43b9d1", "#5884e8", "#be76df", "#e7ae56", "#e56d7c", "#68849b"];
  const artifactCategoryLabels = {
    Unclassified: "Non catégorisé",
    "File system": "Système de fichiers",
    "Browser database (file presence)": "Base de navigateur (fichier présent)",
    "Prefetch (file presence)": "Prefetch (fichier présent)",
    "Registry hive (file presence)": "Ruche du Registre (fichier présent)",
    "Potential persistence location (file presence)": "Emplacement de démarrage potentiel",
    "Recycle Bin (file presence)": "Corbeille (fichier présent)"
  };
  const artifactCategoryName = value => artifactCategoryLabels[value] || value;
  const rawArtifactCategories = window.forensixArtifactCategories || [];
  const artifactChart = document.getElementById("artifactChart");
  if (artifactChart && window.Chart) {
    new Chart(artifactChart, {
      type: "doughnut",
      data: {
        labels: rawArtifactCategories.map(artifactCategoryName),
        datasets: [{ data: window.forensixArtifactCounts || [], backgroundColor: artifactPalette, borderColor: "#0d1b2e", borderWidth: 3 }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "bottom", labels: { color: "#d8e6ee", padding: 16 } } },
        onClick: (_event, elements) => {
          if (!elements.length) return;
          selectedArtifactCategory = rawArtifactCategories[elements[0].index] || "Non catégorisé";
          selectedArtifactType = "";
          applyArtifactFilters();
          document.getElementById("artefactGrid")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
    });
  } else if (artifactChart) {
    artifactChart.hidden = true;
    document.getElementById("artifactChartFallback")?.classList.remove("d-none");
  }
  const fileTypeChart = document.getElementById("fileTypeChart");
  if (fileTypeChart && window.Chart) {
    new Chart(fileTypeChart, {
      type: "bar",
      data: {
        labels: window.forensixFileTypes || [],
        datasets: [{ label: "Entrées indexées", data: window.forensixFileTypeCounts || [], backgroundColor: artifactPalette, borderRadius: 5 }]
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, ticks: { precision: 0, color: "#91a7b6" }, grid: { color: "rgba(145,167,182,.12)" } },
          y: { ticks: { color: "#d8e6ee" }, grid: { display: false } }
        },
        onClick: (_event, elements) => {
          if (!elements.length) return;
          selectedArtifactType = window.forensixFileTypes[elements[0].index] || "Unknown";
          selectedArtifactCategory = "";
          applyArtifactFilters();
          document.getElementById("artefactGrid")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
    });
  } else if (fileTypeChart) {
    fileTypeChart.hidden = true;
    document.getElementById("fileTypeChartFallback")?.classList.remove("d-none");
  }

  const timelineCanvas = document.getElementById("timelineChart");
  const timelineEvents = window.forensixTimelineEvents || [];
  if (timelineCanvas && window.Chart) {
    const categorySelect = document.getElementById("timelineCategory");
    const fromInput = document.getElementById("timelineFrom");
    const toInput = document.getElementById("timelineTo");
    const detailPanel = document.getElementById("timelineEventDetail");
    const countLabel = document.getElementById("timelineVisibleCount");
    const eventList = document.getElementById("timelineEventList");
    const listLimit = document.getElementById("timelineListLimit");
    const listEmpty = document.getElementById("timelineListEmpty");
    const listPageSize = 100;
    let selectedTimelineEventId = null;
    const categories = [...new Set(timelineEvents.map(item => item.category))];
    categories.forEach(category => {
      const option = document.createElement("option");
      option.value = category;
      option.textContent = category;
      categorySelect?.appendChild(option);
    });
    const yCategories = [...new Set(timelineEvents.map(item => item.category))];
    const categoryIcon = event => event.source_type === "network" ? "fa-network-wired" :
      event.category === "Fichier créé" ? "fa-file-circle-plus" :
      event.category === "Fichier modifié" ? "fa-pen-to-square" :
      event.category === "Fichier consulté" ? "fa-eye" :
      event.source_type === "autopsy" ? "fa-file-csv" : "fa-clock";
    const categoryTone = event => event.source_type === "network" ? "is-network" :
      event.category === "Fichier créé" ? "is-created" :
      event.category === "Fichier consulté" ? "is-accessed" :
      event.source_type === "autopsy" ? "is-autopsy" : "is-filesystem";
    const formatTimelineDate = event => new Intl.DateTimeFormat("fr-FR", {
      dateStyle: "medium", timeStyle: "medium", timeZone: "UTC"
    }).format(new Date(event.timestamp_ms)) + " UTC";
    const pointColor = item => item.source_type === "network" ? "#e7ae56" :
      item.category === "Fichier créé" ? "#47e69a" :
      item.category === "Fichier modifié" ? "#43b9d1" :
      item.category === "Fichier consulté" ? "#be76df" :
      item.source_type === "autopsy" ? "#b28ae6" : "#68849b";
    const chart = new Chart(timelineCanvas, {
      type: "scatter",
      data: { datasets: [{ label: "Événements datés", data: [], pointRadius: 6, pointHoverRadius: 9,
        pointBorderWidth: 2, pointBorderColor: "#07111f",
        backgroundColor: context => pointColor(context.raw?.event || {}) }] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 420, easing: "easeOutQuart" },
        onClick: (_event, elements) => {
          if (elements.length) showTimelineDetail(chart.data.datasets[0].data[elements[0].index].event);
        },
        plugins: {
          legend: { labels: { color: "#d8e6ee" } },
          tooltip: { callbacks: { label: context => {
            const event = context.raw.event;
            return `${new Date(event.timestamp_ms).toISOString()} · ${event.title} · ${event.source}`;
          } } }
        },
        scales: {
          x: { type: "linear", ticks: { color: "#91a7b6", callback: value => {
            const date = new Date(Number(value));
            return Number.isNaN(date.getTime()) ? "" :
              new Intl.DateTimeFormat("fr-FR", { dateStyle: "short", timeStyle: "short", timeZone: "UTC" })
                .format(date) + " UTC";
          } }, grid: { color: "rgba(145,167,182,.12)" } },
          y: { type: "linear", min: -0.5, max: Math.max(0.5, yCategories.length - 0.5),
            ticks: { stepSize: 1, color: "#d8e6ee", callback: value => yCategories[Math.round(value)] || "" },
            grid: { color: "rgba(145,167,182,.12)" } }
        }
      }
    });
    const showTimelineDetail = event => {
      if (!detailPanel || !event) return;
      selectedTimelineEventId = event.id;
      eventList?.querySelectorAll(".forensic-timeline-event").forEach(button => {
        button.classList.toggle("is-selected", button.dataset.eventId === event.id);
      });
      detailPanel.replaceChildren();
      const heading = document.createElement("b");
      const headingIcon = document.createElement("i");
      headingIcon.className = `fa ${categoryIcon(event)}`;
      heading.appendChild(headingIcon);
      heading.appendChild(document.createTextNode(` ${event.category} · `));
      const title = document.createElement("span");
      title.textContent = event.title;
      heading.appendChild(title);
      const details = [
        ["Date et heure (UTC)", formatTimelineDate(event)],
        ["Type", event.timestamp_category || event.category],
        ["Source", event.source],
        ["Fichier source", event.source_file],
        ["Détail de la source", event.details],
        ...(event.is_access_time ? [["Fiabilité", "L'atime peut être désactivé, retardé ou mis à jour par le système de fichiers."]] : [])
      ];
      detailPanel.appendChild(heading);
      details.forEach(([label, value]) => {
        const row = document.createElement("p");
        const strong = document.createElement("strong");
        strong.textContent = `${label} : `;
        row.append(strong, document.createTextNode(value || "Non documenté"));
        detailPanel.appendChild(row);
      });
    };
    const renderTimelineList = filtered => {
      if (!eventList) return;
      eventList.replaceChildren();
      const visibleEvents = filtered.slice(0, listPageSize);
      if (listEmpty) listEmpty.hidden = filtered.length > 0;
      if (listLimit) {
        listLimit.textContent = filtered.length > listPageSize
          ? `Affichage de ${visibleEvents.length} sur ${filtered.length}`
          : `${filtered.length} événement(s)`;
      }
      const groups = [];
      visibleEvents.forEach(event => {
        const dateKey = new Date(event.timestamp_ms).toISOString().slice(0, 10);
        let group = groups[groups.length - 1];
        if (!group || group.dateKey !== dateKey) {
          group = { dateKey, events: [] };
          groups.push(group);
        }
        group.events.push(event);
      });
      groups.forEach(group => {
        const section = document.createElement("section");
        section.className = "timeline-date-group";
        const heading = document.createElement("h4");
        const headingIcon = document.createElement("i");
        headingIcon.className = "fa fa-calendar-day";
        const dateLabel = document.createElement("span");
        dateLabel.textContent = new Intl.DateTimeFormat("fr-FR", {
          dateStyle: "full", timeZone: "UTC"
        }).format(new Date(`${group.dateKey}T12:00:00Z`));
        heading.append(headingIcon, dateLabel);
        section.appendChild(heading);

        const groupEvents = document.createElement("div");
        groupEvents.className = "timeline-date-events";
        group.events.forEach((event, index) => {
          const button = document.createElement("button");
          button.type = "button";
          button.className = "forensic-timeline-event";
          button.dataset.eventId = event.id;
          button.style.setProperty("--timeline-order", String(index % 12));
          button.classList.toggle("is-selected", event.id === selectedTimelineEventId);
          button.classList.toggle("is-group-first", index === 0);
          button.classList.toggle("is-group-last", index === group.events.length - 1);
          button.setAttribute("aria-label", `${formatTimelineDate(event)} — ${event.category} — ${event.title}`);

          const rail = document.createElement("span");
          rail.className = `timeline-event-rail ${categoryTone(event)}`;
          const icon = document.createElement("i");
          icon.className = `fa ${categoryIcon(event)}`;
          rail.appendChild(icon);

          const date = document.createElement("time");
          date.className = "timeline-event-date";
          date.dateTime = event.timestamp;
          date.textContent = formatTimelineDate(event);

          const copy = document.createElement("span");
          copy.className = "timeline-event-copy";
          const eventTitle = document.createElement("b");
          eventTitle.textContent = event.title;
          const category = document.createElement("small");
          category.className = `timeline-event-category ${categoryTone(event)}`;
          category.textContent = event.category;
          const source = document.createElement("small");
          source.className = "timeline-event-source";
          source.textContent = [event.source, event.source_file]
            .filter((value, valueIndex, values) => value && values.indexOf(value) === valueIndex)
            .join(" · ");
          copy.append(eventTitle, category, source);
          button.append(rail, date, copy);
          button.addEventListener("click", () => showTimelineDetail(event));
          groupEvents.appendChild(button);
        });
        section.appendChild(groupEvents);
        eventList.appendChild(section);
      });
    };
    const updateTimeline = () => {
      const category = categorySelect?.value || "";
      const from = fromInput?.value ? Date.parse(`${fromInput.value}T00:00:00Z`) : null;
      const to = toInput?.value ? Date.parse(`${toInput.value}T23:59:59Z`) : null;
      const filtered = timelineEvents.filter(event =>
        (!category || event.category === category) &&
        (from === null || event.timestamp_ms >= from) &&
        (to === null || event.timestamp_ms <= to)
      );
      chart.data.datasets[0].data = filtered.map(event => ({
        x: event.timestamp_ms,
        y: yCategories.indexOf(event.category),
        event
      }));
      chart.options.scales.x.min = from === null ? undefined : from;
      chart.options.scales.x.max = to === null ? undefined : to;
      chart.update();
      renderTimelineList(filtered);
      if (countLabel) countLabel.textContent = `${filtered.length} / ${timelineEvents.length} événements horodatés`;
      if (selectedTimelineEventId && !filtered.some(event => event.id === selectedTimelineEventId)) {
        selectedTimelineEventId = null;
        if (detailPanel) {
          detailPanel.replaceChildren();
          const hint = document.createElement("span");
          hint.className = "muted";
          hint.textContent = "Sélectionnez un point ou un événement pour voir sa source et ses limites.";
          detailPanel.appendChild(hint);
        }
      }
    };
    const zoomTimeline = factor => {
      const values = chart.data.datasets[0].data.map(point => point.x);
      if (values.length < 2) return;
      const dataMin = Math.min(...values);
      const dataMax = Math.max(...values);
      const fullRange = dataMax - dataMin;
      if (fullRange <= 1000) return;
      const currentMin = chart.scales.x.min;
      const currentMax = chart.scales.x.max;
      const currentRange = Math.max(1000, currentMax - currentMin);
      const nextRange = Math.min(fullRange, Math.max(1000, currentRange * factor));
      if (nextRange >= fullRange) {
        chart.options.scales.x.min = undefined;
        chart.options.scales.x.max = undefined;
      } else {
        const center = (currentMin + currentMax) / 2;
        let nextMin = center - nextRange / 2;
        let nextMax = center + nextRange / 2;
        if (nextMin < dataMin) {
          nextMax += dataMin - nextMin;
          nextMin = dataMin;
        }
        if (nextMax > dataMax) {
          nextMin -= nextMax - dataMax;
          nextMax = dataMax;
        }
        chart.options.scales.x.min = Math.max(dataMin, nextMin);
        chart.options.scales.x.max = Math.min(dataMax, nextMax);
      }
      chart.update();
    };
    categorySelect?.addEventListener("change", updateTimeline);
    fromInput?.addEventListener("change", updateTimeline);
    toInput?.addEventListener("change", updateTimeline);
    document.getElementById("timelineReset")?.addEventListener("click", () => {
      if (categorySelect) categorySelect.value = "";
      if (fromInput) fromInput.value = "";
      if (toInput) toInput.value = "";
      updateTimeline();
    });
    document.getElementById("timelineZoomIn")?.addEventListener("click", () => zoomTimeline(0.7));
    document.getElementById("timelineZoomOut")?.addEventListener("click", () => zoomTimeline(1.4));
    document.getElementById("timelineZoomReset")?.addEventListener("click", updateTimeline);
    timelineCanvas.addEventListener("wheel", event => {
      if (!event.ctrlKey && !event.shiftKey) return;
      const points = chart.data.datasets[0].data;
      if (!points.length) return;
      event.preventDefault();
      const values = points.map(point => point.x);
      const dataMin = Math.min(...values);
      const dataMax = Math.max(...values);
      const currentMin = chart.scales.x.min;
      const currentMax = chart.scales.x.max;
      const currentRange = Math.max(1000, currentMax - currentMin);
      let nextMin = currentMin;
      let nextMax = currentMax;
      if (event.ctrlKey) {
        const zoomFactor = event.deltaY < 0 ? 0.8 : 1.25;
        const nextRange = Math.min(dataMax - dataMin || currentRange,
          Math.max(1000, currentRange * zoomFactor));
        const anchor = chart.scales.x.getValueForPixel(event.offsetX);
        const ratio = Math.min(1, Math.max(0, (anchor - currentMin) / currentRange));
        nextMin = anchor - nextRange * ratio;
        nextMax = nextMin + nextRange;
      } else {
        const direction = Math.sign(event.deltaY || event.deltaX);
        const shift = currentRange * 0.12 * direction;
        nextMin += shift;
        nextMax += shift;
      }
      if (nextMin < dataMin) {
        nextMax += dataMin - nextMin;
        nextMin = dataMin;
      }
      if (nextMax > dataMax) {
        nextMin -= nextMax - dataMax;
        nextMax = dataMax;
      }
      chart.options.scales.x.min = Math.max(dataMin, nextMin);
      chart.options.scales.x.max = Math.min(dataMax, nextMax);
      chart.update("none");
    }, { passive: false });
    updateTimeline();
  }

  const unplacedTimelineEvents = window.forensixUnplacedTimelineEvents || [];
  const unplacedDetailPanel = document.getElementById("timelineUnplacedDetail");
  document.querySelectorAll(".forensic-unplaced-event[data-event-id]").forEach(button => {
    button.addEventListener("click", () => {
      const event = unplacedTimelineEvents.find(item => item.id === button.dataset.eventId);
      if (!event || !unplacedDetailPanel) return;
      document.querySelectorAll(".forensic-unplaced-event").forEach(item => {
        item.classList.toggle("is-selected", item === button);
      });
      unplacedDetailPanel.replaceChildren();
      const heading = document.createElement("b");
      const icon = document.createElement("i");
      icon.className = `fa ${event.source_type === "autopsy" ? "fa-file-csv" : "fa-clock"}`;
      heading.append(icon, document.createTextNode(` ${event.category} · ${event.title}`));
      unplacedDetailPanel.appendChild(heading);
      [
        ["Horodatage source", event.timestamp_raw],
        ["Source", event.source],
        ["Fichier source", event.source_file],
        ["Détail", event.details]
      ].forEach(([label, value]) => {
        const row = document.createElement("p");
        const strong = document.createElement("strong");
        strong.textContent = `${label} : `;
        row.append(strong, document.createTextNode(value || "Non documenté"));
        unplacedDetailPanel.appendChild(row);
      });
      const note = document.createElement("p");
      note.textContent = "Fuseau absent ou horodatage non reconnu : cet événement est conservé mais non positionné sur l'axe.";
      unplacedDetailPanel.appendChild(note);
    });
  });
});

function formatFileSize(bytes) {
  if (!Number.isFinite(bytes)) return "taille inconnue";
  if (bytes < 1024) return `${bytes} octets`;
  const units = ["Ko", "Mo", "Go", "To"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(2)} ${units[unit]}`;
}

function parseIntegrityDate(value) {
  const localDate = value.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (localDate) {
    return new Date(Number(localDate[3]), Number(localDate[2]) - 1, Number(localDate[1])).getTime();
  }
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function renderCustodyDetails(type, title, records) {
  const container = document.getElementById("custodyDetail");
  if (!container) return;
  container.replaceChildren();
  const heading = document.createElement("div");
  heading.className = "custody-detail-heading";
  heading.innerHTML = '<i class="fa fa-list-check"></i>';
  const headingText = document.createElement("b");
  headingText.textContent = title;
  heading.appendChild(headingText);
  container.appendChild(heading);

  if (!records.length) {
    const empty = document.createElement("div");
    empty.className = "custody-detail-empty";
    empty.textContent = "Aucun événement enregistré pour cette étape. Elle reste non documentée.";
    container.appendChild(empty);
    return;
  }

  records.forEach(record => {
    const card = document.createElement("article");
    card.className = "custody-record-detail";
    const fields = [
      ["Evidence ID", record.evidence_id],
      ["Responsable / investigateur", record.investigator_name || record.collected_by || record.transferred_by || record.received_by],
      ["Collecteur", record.collected_by],
      ["Transféré par", record.transferred_by],
      ["Reçu par", record.received_by],
      ["Date et heure", record.event_time || record.verification_date],
      ["Action effectuée", record.action || (record.calculated_sha256 ? "Calcul SHA-256 enregistré" : "")],
      ["État d'intégrité", record.comparison_status],
      ["Lieu", record.location],
      ["Condition", record.condition],
      ["Notes", record.notes]
    ];
    fields.forEach(([label, value]) => {
      if (value) {
        const line = document.createElement("p");
        const strong = document.createElement("b");
        strong.textContent = `${label} : `;
        line.append(strong, document.createTextNode(value));
        card.appendChild(line);
      }
    });
    if (record.amends_record_id) {
      const amendment = document.createElement("p");
      amendment.className = "custody-amendment-note";
      amendment.textContent = `Correction append-only du record #${record.amends_record_id} — ${record.amendment_reason || "motif non renseigné"}`;
      card.appendChild(amendment);
    } else if (Object.prototype.hasOwnProperty.call(record, "event_type")) {
      const amendButton = document.createElement("button");
      amendButton.type = "button";
      amendButton.className = "btn btn-sm btn-outline-light custody-amend-button";
      amendButton.innerHTML = '<i class="fa fa-pen-to-square"></i> Ajouter une correction';
      amendButton.addEventListener("click", () => openCustodyAmendment(record));
      card.appendChild(amendButton);
    }
    if (record.calculated_sha256) {
      const hash = document.createElement("code");
      hash.textContent = record.calculated_sha256;
      card.appendChild(hash);
      const reference = document.createElement("p");
      reference.textContent = `Hash de référence : ${record.reference_sha256 || "REFERENCE NOT AVAILABLE"}`;
      card.appendChild(reference);
    }
    container.appendChild(card);
  });
}

function openCustodyAmendment(record) {
  const form = document.getElementById("custodyAmendForm");
  if (!form) return;
  form.action = `/preservation/custody/${encodeURIComponent(record.id)}/amend`;
  ["evidence_id", "evidence_name", "collected_by", "transferred_by", "received_by",
    "location", "action", "condition", "notes"].forEach(name => {
    const field = form.elements.namedItem(name);
    if (field) field.value = record[name] || "";
  });
  form.elements.namedItem("event_type").value = record.event_type || "";
  const eventTime = form.elements.namedItem("event_time");
  if (eventTime) eventTime.value = (record.event_time || "").slice(0, 16);
  form.elements.namedItem("amendment_reason").value = "";
  bootstrap.Modal.getOrCreateInstance(document.getElementById("custodyAmendModal")).show();
}

function showIntegrityDetails(recordId) {
  const record = (window.forensixIntegrityRecords || []).find(item => String(item.id) === String(recordId));
  const container = document.getElementById("integrityDetailContent");
  if (!record || !container) return;
  container.replaceChildren();
  const isReportedHash = Boolean(record.recorded_sha256 && !record.calculated_sha256);
  const values = [
    ["Fichier", record.original_filename],
    ["Evidence ID", record.evidence_id],
    ["Taille", record.file_size ? `${Number(record.file_size).toLocaleString()} octets` : null],
    [isReportedHash ? "SHA-256 rapporté" : "SHA-256 calculé", record.calculated_sha256 || record.recorded_sha256],
    ["SHA-256 de référence", record.reference_sha256 || "REFERENCE NOT AVAILABLE"],
    ["Statut", record.comparison_status],
    ["Date", record.verification_date],
    ["Investigateur / source", record.investigator_name || (isReportedHash ? "Rapport de référence" : "Non renseigné")],
    ...(isReportedHash ? [["Note", "Hash extrait du rapport de référence ; aucun calcul local ni comparaison n'a été effectué."]] : [])
  ];
  values.forEach(([label, value]) => {
    const term = document.createElement("dt");
    term.textContent = label;
    const description = document.createElement("dd");
    description.textContent = value || "Non documenté";
    if (label.includes("SHA-256")) description.className = "hash-detail-value";
    container.append(term, description);
  });
}
