
import {
    appendFile,
    mkdir,
    readFile
} from "node:fs/promises";

import path from "node:path";
import { randomUUID } from "node:crypto";

import type { ThreatEvent } from "./ThreatDetector";

export type IncidentStatus =
    | "pending_review"
    | "confirmed"
    | "dismissed";

export type IncidentDecision =
    | "confirm"
    | "dismiss";

export interface DefenseIncident {
    id: string;
    detectedAt: string;
    status: IncidentStatus;
    threat: ThreatEvent;

    // Серверы, компрометация которых подтверждена администратором
    affectedServerIds?: string[];

    decisionAt?: string;
    decidedBy?: string;
}

type DefenseLogEntry =
    | {
        type: "incident_created";
        incident: DefenseIncident;
    }
    | {
        type: "incident_decided";
        incidentId: string;
        status: "confirmed" | "dismissed";
        decisionAt: string;
        decidedBy: string;
        affectedServerIds?: string[];
    };

export type IncidentDecisionResult =
    | {
        status: "updated";
        incident: DefenseIncident;
    }
    | {
        status: "not_found";
    }
    | {
        status: "already_decided";
        incident: DefenseIncident;
    };

export interface CompromiseHistoryEntry {
    incidentId: string;
    decisionAt: string;
    decidedBy: string;
    affectedServerIds: string[];
}

export class DefenseController {

    private readonly incidents = new Map<
        string,
        DefenseIncident
    >();

    private readonly decisionsInProgress =
        new Set<string>();

    private initialized = false;

    constructor(
        private readonly logPath: string
    ) {}

    // Восстановление истории инцидентов
    public async initialize(): Promise<void> {

        if (this.initialized) {
            return;
        }

        await mkdir(path.dirname(this.logPath), {
            recursive: true
        });

        let content: string;

        try {
            content = await readFile(
                this.logPath,
                "utf8"
            );

        } catch (error) {

            const code =
                (error as NodeJS.ErrnoException).code;

            if (code !== "ENOENT") {
                throw error;
            }

            this.initialized = true;

            console.log("[DEFENSE] Restored 0 incidents.");

            return;
        }

        for (const line of content.split(/\r?\n/)) {

            if (!line.trim()) {
                continue;
            }

            try {
                const entry = JSON.parse(
                    line
                ) as DefenseLogEntry;

                if (entry.type === "incident_created") {

                    this.incidents.set(
                        entry.incident.id,
                        entry.incident
                    );
                }

                if (entry.type === "incident_decided") {

                    const incident = this.incidents.get(
                        entry.incidentId
                    );

                    if (incident) {

                        this.incidents.set(
                            entry.incidentId,
                            {
                                ...incident,
                                status: entry.status,
                                decisionAt: entry.decisionAt,
                                decidedBy: entry.decidedBy,

                                affectedServerIds:
                                    entry.affectedServerIds ?? []
                            }
                        );
                    }
                }

            } catch {
                console.warn(
                    "[DEFENSE] Skipping invalid journal entry."
                );
            }
        }

        this.initialized = true;

        console.log(
            `[DEFENSE] Restored ${this.incidents.size} incidents.`
        );
    }

    // Регистрация обнаруженной угрозы
    public async registerThreat(
        threat: ThreatEvent
    ): Promise<DefenseIncident> {

        this.ensureInitialized();

        const incident: DefenseIncident = {
            id: randomUUID(),
            detectedAt: threat.timestamp,
            status: "pending_review",
            threat
        };

        await this.writeLog({
            type: "incident_created",
            incident
        });

        this.incidents.set(
            incident.id,
            incident
        );

        console.warn(
            `[DEFENSE] New incident registered: ${incident.id}`
        );

        return incident;
    }

    // Получение списка инцидентов
    public getIncidents(): DefenseIncident[] {

        this.ensureInitialized();

        return Array.from(
            this.incidents.values()
        ).sort(
            (a, b) =>
                Date.parse(b.detectedAt) -
                Date.parse(a.detectedAt)
        );
    }

    // Получение совокупного списка скомпрометированных серверов
    public getCompromisedServerIds(): string[] {

        this.ensureInitialized();

        const compromised = new Set<string>();

        for (const incident of this.incidents.values()) {

            if (
                incident.status !== "confirmed" ||
                !incident.affectedServerIds
            ) {
                continue;
            }

            for (const serverId of incident.affectedServerIds) {
                compromised.add(serverId);
            }
        }

        return Array.from(compromised).sort();
    }

    // История компрометации с привязкой к инцидентам
    public getCompromiseHistory(): CompromiseHistoryEntry[] {

        this.ensureInitialized();

        return this.getIncidents()
            .filter(
                incident =>
                    incident.status === "confirmed" &&
                    !!incident.affectedServerIds?.length
            )
            .map(incident => ({
                incidentId: incident.id,
                decisionAt: incident.decisionAt ?? "",
                decidedBy: incident.decidedBy ?? "unknown",
                affectedServerIds:
                    [...incident.affectedServerIds!]
            }));
    }

    // Сводная информация
    public getSnapshot() {

        const incidents = this.getIncidents();

        const compromisedServerIds =
            this.getCompromisedServerIds();

        return {
            totalIncidents: incidents.length,

            pendingReview: incidents.filter(
                item => item.status === "pending_review"
            ).length,

            confirmed: incidents.filter(
                item => item.status === "confirmed"
            ).length,

            dismissed: incidents.filter(
                item => item.status === "dismissed"
            ).length,

            compromisedServers: compromisedServerIds.length,
            compromisedServerIds,

            incidents
        };
    }

    // Подтверждение или отклонение инцидента
    public async decideIncident(
        incidentId: string,
        decision: IncidentDecision,
        decidedBy: string,
        affectedServerIds: string[] = []
    ): Promise<IncidentDecisionResult> {

        this.ensureInitialized();

        const incident = this.incidents.get(incidentId);

        if (!incident) {
            return {
                status: "not_found"
            };
        }

        if (
            incident.status !== "pending_review" ||
            this.decisionsInProgress.has(incidentId)
        ) {
            return {
                status: "already_decided",
                incident
            };
        }

        const normalizedServerIds = Array.from(
            new Set(
                affectedServerIds
                    .map(id => id.trim())
                    .filter(Boolean)
            )
        );

        if (
            decision === "confirm" &&
            normalizedServerIds.length === 0
        ) {
            throw new Error(
                "At least one affected server must be specified"
            );
        }

        this.decisionsInProgress.add(incidentId);

        try {

            const currentIncident =
                this.incidents.get(incidentId);

            if (
                !currentIncident ||
                currentIncident.status !== "pending_review"
            ) {
                return {
                    status: "already_decided",
                    incident: currentIncident ?? incident
                };
            }

            const decisionAt = new Date().toISOString();

            const newStatus =
                decision === "confirm"
                    ? "confirmed"
                    : "dismissed";

            const operator =
                decidedBy.trim().slice(0, 128) ||
                "local-admin";

            const entry: DefenseLogEntry = {
                type: "incident_decided",
                incidentId,
                status: newStatus,
                decisionAt,
                decidedBy: operator,

                affectedServerIds:
                    decision === "confirm"
                        ? normalizedServerIds
                        : []
            };

            await this.writeLog(entry);

            const updatedIncident: DefenseIncident = {
                ...currentIncident,
                status: newStatus,
                decisionAt,
                decidedBy: operator,

                affectedServerIds:
                    decision === "confirm"
                        ? normalizedServerIds
                        : []
            };

            this.incidents.set(
                incidentId,
                updatedIncident
            );

            console.log(
                `[DEFENSE] Incident ${incidentId}: ${newStatus}`
            );

            return {
                status: "updated",
                incident: updatedIncident
            };

        } finally {
            this.decisionsInProgress.delete(incidentId);
        }
    }

    private async writeLog(
        entry: DefenseLogEntry
    ): Promise<void> {

        await mkdir(path.dirname(this.logPath), {
            recursive: true
        });

        await appendFile(
            this.logPath,
            JSON.stringify(entry) + "\n",
            "utf8"
        );
    }

    private ensureInitialized(): void {

        if (!this.initialized) {
            throw new Error(
                "DefenseController has not been initialized"
            );
        }
    }
}
