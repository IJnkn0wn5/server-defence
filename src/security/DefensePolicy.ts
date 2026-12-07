import type { DefenseIncident } from "./DefenseController";

export interface DefenseNodeCheck {
    serverId: string;

    online: boolean;
    storageAccessible: boolean;

    fileCount: number | null;

    nextServerId: string | null;
    expectedNextServerId: string | null;

    compromised: boolean;
    eligibleDestination: boolean;

    storageError?: string;
}

export interface DefensePolicyCheck {
    name: string;
    passed: boolean;
    details: string;
}

export interface DefensePolicyEvaluation {
    approved: boolean;
    reason: string;
    checks: DefensePolicyCheck[];
}

export class DefensePolicy {

    public evaluate(
        incident: DefenseIncident,
        nodes: DefenseNodeCheck[],
        compromisedServerIds: string[] =
            incident.affectedServerIds ?? []
    ): DefensePolicyEvaluation {

        const compromisedIds = Array.from(
            new Set(compromisedServerIds)
        );

        const configuredIds = new Set(
            nodes.map(node => node.serverId)
        );

        const compromisedSet = new Set(compromisedIds);

        // 1. Инцидент должен быть подтверждён.
        const confirmed =
            incident.status === "confirmed";

        // 2. Для работы инфраструктуры нужно минимум три сервера.
        const serversConfigured =
            nodes.length >= 3;

        // 3. Идентификаторы серверов должны быть уникальными.
        const uniqueServerIds =
            configuredIds.size === nodes.length;

        // 4. Проверяем, что затронутые текущим инцидентом серверы
        // действительно присутствуют в общей истории компрометации.
        const incidentAffectedIds =
            incident.affectedServerIds ?? [];

        const incidentScopeValid =
            incidentAffectedIds.length > 0 &&
            incidentAffectedIds.every(
                serverId =>
                    compromisedSet.has(serverId) &&
                    configuredIds.has(serverId)
            );

        // 5. Проверяем, что все известные скомпрометированные
        // серверы присутствуют в текущей конфигурации.
        const unknownCompromisedIds = compromisedIds.filter(
            serverId => !configuredIds.has(serverId)
        );

        const compromisedServersKnown =
            compromisedIds.length > 0 &&
            unknownCompromisedIds.length === 0;

        // 6. Скомпрометированные серверы должны иметь доступные
        // хранилища, чтобы система могла прочитать их файлы.
        const compromisedNodes = nodes.filter(
            node => compromisedSet.has(node.serverId)
        );

        const compromisedSourceStorageAvailable =
            compromisedServersKnown &&
            compromisedNodes.length === compromisedIds.length &&
            compromisedNodes.every(
                node => node.storageAccessible
            );

        // 7. Должен существовать хотя бы один безопасный сервер,
        // который работает и имеет доступное хранилище.
        const eligibleDestinations = nodes.filter(
            node =>
                node.eligibleDestination &&
                !node.compromised
        );
        const allServersCompromised =
            nodes.length > 0 &&
            nodes.every(node => node.compromised);

        const safeDestinationAvailable =
            allServersCompromised ||
            eligibleDestinations.length > 0;
        // 8. Проверяем исходные связи серверов.
        // При этом не требуем, чтобы каждый сервер был включён.
        const chainValid =
            nodes.length > 0 &&
            nodes.every(
                node =>
                    node.nextServerId ===
                    node.expectedNextServerId
            );

        const checks: DefensePolicyCheck[] = [

            {
                name: "confirmed_incident",
                passed: confirmed,
                details: confirmed
                    ? "Incident was confirmed by administrator"
                    : "Incident has not been confirmed"
            },

            {
                name: "minimum_server_count",
                passed: serversConfigured,
                details: serversConfigured
                    ? `${nodes.length} servers configured`
                    : `At least 3 servers are required, found ${nodes.length}`
            },

            {
                name: "unique_server_ids",
                passed: uniqueServerIds,
                details: uniqueServerIds
                    ? "All server identifiers are unique"
                    : "Duplicate server identifiers detected"
            },

            {
                name: "incident_scope",
                passed: incidentScopeValid,
                details: incidentScopeValid
                    ? "Affected servers are included in the compromise history"
                    : "Incident contains invalid or unknown affected servers"
            },

            {
                name: "compromised_servers_known",
                passed: compromisedServersKnown,
                details: compromisedServersKnown
                    ? "All compromised servers exist in the current configuration"
                    : `Unknown compromised servers: ${unknownCompromisedIds.join(", ") || "none identified"}`
            },

            {
                name: "compromised_source_storage",
                passed: compromisedSourceStorageAvailable,
                details: compromisedSourceStorageAvailable
                    ? "Storage of every compromised server is accessible"
                    : "One or more compromised server storages are unavailable"
            },

            {
                name: "safe_destination_available",
                passed: safeDestinationAvailable,
                details: allServersCompromised
                    ? "All configured servers are compromised; archive preparation is required"
                    : safeDestinationAvailable
                        ? `${eligibleDestinations.length} safe destination servers available`
                        : "No online and accessible safe destination server found"
            },

            {
                name: "chain_integrity",
                passed: chainValid,
                details: chainValid
                    ? "Configured server topology is valid"
                    : "Server topology contains an incorrect connection"
            }
        ];

        const approved = checks.every(
            check => check.passed
        );


        return {
            approved,

            reason: !approved
                ? "preflight_checks_failed"
                : allServersCompromised
                    ? "archive_required"
                    : "preflight_passed",

            checks
        };
    }
}