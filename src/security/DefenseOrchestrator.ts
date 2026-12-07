import {
    appendFile,
    mkdir,
    readFile,
    readdir
} from "node:fs/promises";

import path from "node:path";
import { randomUUID } from "node:crypto";

import type { ServerNode } from "../server/ServerNode";

import type {
    DefenseController,
    DefenseIncident
} from "./DefenseController";

import {
    DefensePolicy,
    type DefenseNodeCheck,
    type DefensePolicyEvaluation
} from "./DefensePolicy";

import {
    FileInventoryManager,
    type FileInventorySnapshot
} from "../transfer/FileInventoryManager";

import {
    TransferPlanner,
    type TransferPlan
} from "../transfer/TransferPlanner";

export interface DefenseExecution {
    id: string;
    incidentId: string;

    startedAt: string;
    completedAt: string;

    mode: "simulation";

    status:
        | "simulation_completed"
        | "blocked";

    policy: DefensePolicyEvaluation;

    servers: DefenseNodeCheck[];

    compromisedServerIds: string[];
    eligibleDestinationServerIds: string[];

    inventory?: FileInventorySnapshot;

    transferPlan?: TransferPlan;

    plannedActions: string[];
}

interface DefenseExecutionLogEntry {
    type: "execution_recorded";
    execution: DefenseExecution;
}

export type DefenseExecutionResult =
    | {
        status: "completed";
        execution: DefenseExecution;
    }
    | {
        status: "blocked";
        execution: DefenseExecution;
    }
    | {
        status: "not_found";
    }
    | {
        status: "not_confirmed";
        incidentStatus: string;
    }
    | {
        status: "already_executed";
        execution: DefenseExecution;
    }
    | {
        status: "already_running";
    };

export class DefenseOrchestrator {

    private readonly inventoryManager =
        new FileInventoryManager();

    private readonly transferPlanner =
        new TransferPlanner();

    private executions: DefenseExecution[] = [];

    private readonly runningIncidents =
        new Set<string>();

    private initialized = false;

    constructor(
        private readonly defenseController: DefenseController,
        private readonly servers: ServerNode[],
        private readonly defensePolicy: DefensePolicy,
        private readonly logPath: string
    ) {}

    // Восстановление истории операций.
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

            console.log(
                "[ORCHESTRATOR] Restored 0 executions."
            );

            return;
        }

        for (const line of content.split(/\r?\n/)) {

            if (!line.trim()) {
                continue;
            }

            try {
                const entry = JSON.parse(
                    line
                ) as DefenseExecutionLogEntry;

                if (
                    entry.type === "execution_recorded" &&
                    entry.execution?.id
                ) {

                    // Совместимость с операциями,
                    // созданными предыдущими версиями оркестратора.
                    const restoredExecution: DefenseExecution = {
                        ...entry.execution,

                        compromisedServerIds:
                            entry.execution.compromisedServerIds ?? [],

                        eligibleDestinationServerIds:
                            entry.execution.eligibleDestinationServerIds ?? [],

                        servers: (entry.execution.servers ?? []).map(
                            node => ({
                                ...node,

                                compromised:
                                    node.compromised ?? false,

                                eligibleDestination:
                                    node.eligibleDestination ??
                                    (
                                        node.online &&
                                        node.storageAccessible
                                    )
                            })
                        )
                    };

                    this.executions.push(
                        restoredExecution
                    );
                }

            } catch {
                console.warn(
                    "[ORCHESTRATOR] Skipping invalid journal entry."
                );
            }
        }

        this.initialized = true;

        console.log(
            `[ORCHESTRATOR] Restored ${this.executions.length} executions.`
        );
    }

    // Получение истории операций.
    public getExecutions(): DefenseExecution[] {

        this.ensureInitialized();

        return [...this.executions].sort(
            (a, b) =>
                Date.parse(b.startedAt) -
                Date.parse(a.startedAt)
        );
    }

    // Получение успешно подготовленной операции.
    public getPreparedExecution(
        incidentId: string,
        executionId: string
    ): DefenseExecution | undefined {

        this.ensureInitialized();

        return this.executions.find(
            execution =>
                execution.id === executionId &&
                execution.incidentId === incidentId &&
                execution.mode === "simulation" &&
                execution.status === "simulation_completed" &&
                execution.policy.approved &&
                !!execution.inventory &&
                !!execution.transferPlan
        );
    }

    // Запуск предварительной проверки защитной операции.
    public async execute(
        incidentId: string
    ): Promise<DefenseExecutionResult> {

        this.ensureInitialized();

        const incident = this.defenseController
            .getIncidents()
            .find(item => item.id === incidentId);

        if (!incident) {
            return {
                status: "not_found"
            };
        }

        if (incident.status !== "confirmed") {
            return {
                status: "not_confirmed",
                incidentStatus: incident.status
            };
        }

        // Не разрешаем повторную подготовку уже выполненной операции.
        const previousExecution = this.executions.find(
            execution =>
                execution.incidentId === incidentId &&
                execution.status === "simulation_completed"
        );

        if (previousExecution) {
            return {
                status: "already_executed",
                execution: previousExecution
            };
        }

        // Защита от одновременного запуска одной операции.
        if (this.runningIncidents.has(incidentId)) {
            return {
                status: "already_running"
            };
        }

        this.runningIncidents.add(incidentId);

        try {

            const startedAt = new Date().toISOString();

            // 1. Получаем полную историю компрометации.
            const compromisedServerIds =
                this.defenseController.getCompromisedServerIds();

            // 2. Определяем состояние каждого сервера.
            const serverChecks =
                await this.inspectInfrastructure(
                    compromisedServerIds
                );

            // 3. Проверяем предварительные условия.
            const policyResult =
                this.defensePolicy.evaluate(
                    incident,
                    serverChecks,
                    compromisedServerIds
                );

            const additionalChecks: {
                name: string;
                passed: boolean;
                details: string;
            }[] = [];

            let inventory: FileInventorySnapshot | undefined;

            let transferPlan: TransferPlan | undefined;

            let additionalFailureReason:
                string | undefined;

            let eligibleDestinationServerIds: string[] = [];

            // 4. Собираем инвентаризацию,
            // только если основные проверки прошли.
            if (policyResult.approved) {

                try {

                    inventory =
                        await this.inventoryManager.collect(
                            this.servers
                        );

                    const inventoriedServerIds = new Set(
                        inventory.servers.map(
                            server => server.serverId
                        )
                    );

                    // Проверяем, удалось ли прочитать файлы
                    // каждого скомпрометированного источника.
                    const missingCompromisedSources =
                        compromisedServerIds.filter(
                            serverId =>
                                !inventoriedServerIds.has(serverId)
                        );

                    const compromisedSourcesAvailable =
                        missingCompromisedSources.length === 0;

                    additionalChecks.push({
                        name: "compromised_source_inventory",

                        passed: compromisedSourcesAvailable,

                        details: compromisedSourcesAvailable
                            ? "All compromised server storages were inventoried"
                            : "Unavailable compromised sources: " +
                                missingCompromisedSources.join(", ")
                    });

                    // Получатели должны быть безопасными,
                    // включёнными и полностью проверенными.
                    eligibleDestinationServerIds =
                        serverChecks
                            .filter(
                                server =>
                                    server.eligibleDestination &&
                                    inventoriedServerIds.has(server.serverId)
                            )
                            .map(server => server.serverId);

                    const safeDestinationInventoryAvailable =
                    eligibleDestinationServerIds.length > 0;

                // Отдельно определяем сценарий полной компрометации.
                // В этом случае безопасный получатель не требуется:
                // вместо передачи будет подготавливаться архив.
                const archiveRequired =
                    policyResult.reason === "archive_required";

                additionalChecks.push({
                    name: "safe_destination_inventory",

                    passed:
                        archiveRequired ||
                        safeDestinationInventoryAvailable,

                    details: archiveRequired
                        ? "All servers are compromised. Safe destination is not required; archive preparation selected."
                        : safeDestinationInventoryAvailable
                            ? `${eligibleDestinationServerIds.length} safe destination servers inventoried`
                            : "No safe destination server has a complete inventory"
                });

                // Недоступность постороннего сервера
                // не мешает инвентаризации остальных.
                additionalChecks.push({
                    name: "inventory_scan",
                    passed: true,

                    details:
                        `Successfully inventoried ${inventory.servers.length} ` +
                        `of ${inventory.totalServers} servers. ` +
                        `${inventory.totalFiles} files and ` +
                        `${inventory.totalBytes} bytes scanned. ` +
                        `${inventory.unavailableServers.length} servers unavailable.`
                });

                // Создаём план, если доступны все необходимые источники.
                // Для полной компрометации вместо безопасного получателя
                // требуется доступность хранилищ всех скомпрометированных серверов.
                if (
                    compromisedSourcesAvailable &&
                    (
                        archiveRequired ||
                        safeDestinationInventoryAvailable
                    )
                ) {

                    try {
                        transferPlan =
                            this.transferPlanner.createPlan(
                                incidentId,
                                inventory,
                                this.servers,
                                compromisedServerIds,
                                serverChecks.map(server => ({
                                    serverId: server.serverId,
                                    online: server.online,
                                    storageAccessible:
                                        server.storageAccessible,
                                    compromised: server.compromised
                                }))
                            );

                        additionalChecks.push({
                            name: "dynamic_transfer_plan",

                            passed: true,

                            details: transferPlan.archiveRequired
                                ? `Prepared archive manifest with ${transferPlan.archiveCandidates.length} files from ${transferPlan.totalServers} servers.`
                                : `Created ${transferPlan.stages.length} stages with ${transferPlan.totalTransferItems} transfer items across ${transferPlan.eligibleServerIds.length} safe destinations.`
                        });

                    } catch (error) {
                        additionalFailureReason =
                            "dynamic_transfer_plan_failed";

                        additionalChecks.push({
                            name: "dynamic_transfer_plan",
                            passed: false,
                            details: error instanceof Error
                                ? error.message
                                : "Unknown transfer planning error"
                        });
                    }

                } else {

                    additionalFailureReason =
                        !compromisedSourcesAvailable
                            ? "compromised_source_inventory_failed"
                            : archiveRequired
                                ? "archive_inventory_incomplete"
                                : "transfer_endpoints_unavailable";
                }
                    
                } catch (error) {

                    additionalFailureReason =
                        "file_inventory_failed";

                    additionalChecks.push({
                        name: "inventory_scan",

                        passed: false,

                        details: error instanceof Error
                            ? error.message
                            : "Unknown inventory error"
                    });
                }
            }

            // 6. Формируем итоговую оценку.
            const finalPolicy: DefensePolicyEvaluation = {
                approved:
                    policyResult.approved &&
                    additionalChecks.every(
                        check => check.passed
                    ),

                reason:
                    additionalFailureReason ??
                    (
                        policyResult.reason === "archive_required"
                            ? "archive_required"
                            : !policyResult.approved
                                ? policyResult.reason
                                : "preflight_passed"
                    ),

                checks: [
                    ...policyResult.checks,
                    ...additionalChecks
                ]
            };

            // 7. Фиксируем действия, которые удалось подготовить.
            const plannedActions = transferPlan
                ? [
                    "validate_confirmed_incident",
                    "load_compromise_history",
                    "inspect_server_availability",
                    "inventory_accessible_storage",
                    "calculate_sha256_checksums",

                    ...(transferPlan.archiveRequired
                        ? [
                            "prepare_full_network_archive_manifest",
                            "await_archive_module_implementation"
                        ]
                        : [
                            "identify_safe_destination_servers",
                            "build_dynamic_transfer_plan",
                            "await_explicit_execution_approval"
                        ])
                ]
                : [];

            const completedAt = new Date().toISOString();

            const execution: DefenseExecution = {
                id: randomUUID(),

                incidentId,

                startedAt,
                completedAt,

                mode: "simulation",

                status: finalPolicy.approved
                    ? "simulation_completed"
                    : "blocked",

                policy: finalPolicy,

                servers: serverChecks,

                compromisedServerIds: [
                    ...compromisedServerIds
                ],

                eligibleDestinationServerIds: [
                    ...eligibleDestinationServerIds
                ],

                ...(inventory ? { inventory } : {}),

                ...(transferPlan ? { transferPlan } : {}),

                plannedActions
            };

            // 8. Сохраняем результат проверки.
            const entry: DefenseExecutionLogEntry = {
                type: "execution_recorded",
                execution
            };

            await mkdir(
                path.dirname(this.logPath),
                { recursive: true }
            );

            await appendFile(
                this.logPath,
                JSON.stringify(entry) + "\n",
                "utf8"
            );

            this.executions.push(execution);

            console.log(
                `[ORCHESTRATOR] Execution ${execution.id}: ${execution.status}`
            );

            if (execution.status === "blocked") {
                return {
                    status: "blocked",
                    execution
                };
            }

            return {
                status: "completed",
                execution
            };

        } finally {
            this.runningIncidents.delete(incidentId);
        }
    }

    // Проверка состояния серверов и файловых хранилищ.
    private async inspectInfrastructure(
        compromisedServerIds: string[]
    ): Promise<DefenseNodeCheck[]> {

        const compromisedSet = new Set(
            compromisedServerIds
        );

        return Promise.all(
            this.servers.map(
                async (server, index) => {

                    const online = server.isRunning();

                    let storageAccessible = false;
                    let fileCount: number | null = null;
                    let storageError: string | undefined;

                    try {

                        const entries = await readdir(
                            server.storageDirectory,
                            {
                                withFileTypes: true
                            }
                        );

                        storageAccessible = true;

                        fileCount = entries.filter(
                            entry => entry.isFile()
                        ).length;

                    } catch (error) {

                        storageAccessible = false;

                        storageError = error instanceof Error
                            ? error.message
                            : "Unknown storage error";
                    }

                    const expectedNextServerId =
                        index < this.servers.length - 1
                            ? this.servers[index + 1].id
                            : null;

                    const compromised =
                        compromisedSet.has(server.id);

                    // Скомпрометированный сервер никогда
                    // не попадает в список получателей.
                    const eligibleDestination =
                        !compromised &&
                        online &&
                        storageAccessible;

                    return {
                        serverId: server.id,

                        online,

                        storageAccessible,

                        fileCount,

                        nextServerId:
                            server.getNextServer()?.id ?? null,

                        expectedNextServerId,

                        compromised,

                        eligibleDestination,

                        ...(storageError
                            ? { storageError }
                            : {})
                    };
                }
            )
        );
    }

    private ensureInitialized(): void {

        if (!this.initialized) {
            throw new Error(
                "DefenseOrchestrator has not been initialized"
            );
        }
    }
}