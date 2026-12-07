
import {
    appendFile,
    mkdir,
    readFile
} from "node:fs/promises";

import path from "node:path";
import { randomUUID } from "node:crypto";

import type { ServerNode } from "../server/ServerNode";

import type { DefenseController } from "../security/DefenseController";
import type { DefenseExecution } from "../security/DefenseOrchestrator";

import {
    FileInventoryManager,
    type FileInventorySnapshot
} from "./FileInventoryManager";

import {
    TransferPlanner,
    type TransferPlan,
    type ArchiveCandidate
} from "./TransferPlanner";

import {
    TransferManager,
    type TransferFileReceipt
} from "./TransferManager";

export interface ExecutedTransferFile {
    receipt: TransferFileReceipt;

    expectedDestinationName: string;

    verified: boolean;

    transferredAt: string;
}

export interface TransferStageExecution {
    order: number;

    sourceServerId: string;
    destinationServerId: string;

    startedAt: string;
    completedAt?: string;

    status: "running" | "completed" | "failed";

    expectedFileCount: number;

    files: ExecutedTransferFile[];

    error?: string;
}

export interface TransferExecutionRecord {
    id: string;

    incidentId: string;
    simulationId: string;
    transferPlanId: string;

    mode: "copy";

    startedAt: string;
    completedAt?: string;

    status:
        | "running"
        | "completed"
        | "failed"
        | "interrupted";

    totalTransferredFiles: number;
    totalTransferredBytes: number;

    stages: TransferStageExecution[];

    finalInventory?: FileInventorySnapshot;

    archiveCandidates?: ArchiveCandidate[];

    error?: string;
}

interface TransferExecutionLogEntry {
    type: "execution_snapshot";
    execution: TransferExecutionRecord;
}

export type TransferExecutionResult =
    | {
        status: "completed";
        execution: TransferExecutionRecord;
    }
    | {
        status: "failed";
        execution: TransferExecutionRecord;
    }
    | {
        status: "blocked";
        reason: string;
    }
    | {
        status: "not_found";
    }
    | {
        status: "not_confirmed";
        incidentStatus: string;
    }
    | {
        status: "simulation_not_found";
    }
    | {
        status: "already_executed";
        execution: TransferExecutionRecord;
    }
    | {
        status: "already_running";
    };

export class TransferExecutionEngine {

    private readonly inventoryManager =
        new FileInventoryManager();

    private readonly transferPlanner =
        new TransferPlanner();

    private readonly executions =
        new Map<string, TransferExecutionRecord>();

    private readonly runningIncidents =
        new Set<string>();

    private initialized = false;

    constructor(
        private readonly defenseController: DefenseController,

        private readonly servers: ServerNode[],

        private readonly transferManager: TransferManager,

        private readonly getPreparedExecution: (
            incidentId: string,
            simulationId: string
        ) => DefenseExecution | undefined,

        private readonly logPath: string
    ) {}

    // Восстановление журнала передач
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
                "[TRANSFER-ENGINE] Restored 0 executions."
            );

            return;
        }

        const latestExecutions =
            new Map<string, TransferExecutionRecord>();

        for (const line of content.split(/\r?\n/)) {

            if (!line.trim()) {
                continue;
            }

            try {
                const entry = JSON.parse(
                    line
                ) as TransferExecutionLogEntry;

                if (
                    entry.type === "execution_snapshot" &&
                    entry.execution?.id
                ) {
                    latestExecutions.set(
                        entry.execution.id,
                        entry.execution
                    );
                }

            } catch {
                console.warn(
                    "[TRANSFER-ENGINE] Skipping invalid journal entry."
                );
            }
        }

        for (const execution of latestExecutions.values()) {
            this.executions.set(
                execution.id,
                execution
            );
        }

        this.initialized = true;

        // Если процесс завершился во время передачи,
        // не разрешаем автоматически запускать её повторно.
        for (const execution of this.executions.values()) {

            if (execution.status === "running") {

                execution.status = "interrupted";

                execution.completedAt =
                    new Date().toISOString();

                execution.error =
                    "Process stopped before transfer execution completed";

                await this.persist(execution);
            }
        }

        console.log(
            `[TRANSFER-ENGINE] Restored ${this.executions.size} executions.`
        );
    }

    // Получение истории передач
    public getExecutions(): TransferExecutionRecord[] {

        this.ensureInitialized();

        return Array.from(
            this.executions.values()
        ).sort(
            (a, b) =>
                Date.parse(b.startedAt) -
                Date.parse(a.startedAt)
        );
    }

    // Реальное исполнение подготовленного плана
    public async execute(
        incidentId: string,
        simulationId: string
    ): Promise<TransferExecutionResult> {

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

        const simulation = this.getPreparedExecution(
            incidentId,
            simulationId
        );

        if (!simulation) {
            return {
                status: "simulation_not_found"
            };
        }

        const plan = simulation.transferPlan;

        const initialInventory = simulation.inventory;

        if (
            !plan ||
            !initialInventory ||
            plan.version !== 3 ||
            !simulation.policy.approved
        ) {
            return {
                status: "blocked",
                reason: "Invalid or outdated transfer plan"
            };
        }

        if (plan.archiveRequired) {
            return {
                status: "blocked",
                reason: "All servers are compromised. Archive phase is required, but not implemented yet."
            };
        }

        // Одна операция на один инцидент.
        // Не допускаем повторной передачи после сбоя
        // без отдельной процедуры восстановления.
        const previousExecution = Array.from(
            this.executions.values()
        ).find(
            execution =>
                execution.incidentId === incidentId
        );

        if (previousExecution) {
            return {
                status: "already_executed",
                execution: previousExecution
            };
        }

        if (this.runningIncidents.has(incidentId)) {
            return {
                status: "already_running"
            };
        }

        this.runningIncidents.add(incidentId);

        let execution: TransferExecutionRecord | undefined;

        try {

            // 1. Повторно проверяем состояние инфраструктуры
            const infrastructureProblem =
                this.validateInfrastructure();

            if (infrastructureProblem) {
                return {
                    status: "blocked",
                    reason: infrastructureProblem
                };
            }

            // 2. Повторно собираем инвентаризацию
            const currentInventory =
                await this.inventoryManager.collect(
                    this.servers
                );

            // Проверяем, что файлы не изменились
            // после создания плана
            if (
                !this.sameInventory(
                    initialInventory,
                    currentInventory
                )
            ) {
                return {
                    status: "blocked",
                    reason: "Inventory changed after simulation"
                };
            }

            // 3. Пересчитываем план и сравниваем его
            // с сохранённым планом симуляции
            const refreshedPlan =
                this.transferPlanner.createPlan(
                    incidentId,
                    currentInventory,
                    this.servers,
                    this.defenseController.getCompromisedServerIds(),
                    this.servers.map(server => ({
                        serverId: server.id,
                        online: server.isRunning(),
                        storageAccessible: true,
                        compromised:
                            this.defenseController
                                .getCompromisedServerIds()
                                .includes(server.id)
                    }))
                );

            if (
                !this.samePlan(plan, refreshedPlan)
            ) {
                return {
                    status: "blocked",
                    reason: "Transfer plan no longer matches infrastructure"
                };
            }

            // 4. Регистрируем реальное исполнение
            execution = {
                id: randomUUID(),

                incidentId,
                simulationId,
                transferPlanId: plan.id,

                mode: "copy",

                startedAt: new Date().toISOString(),

                status: "running",

                totalTransferredFiles: 0,
                totalTransferredBytes: 0,

                stages: []
            };

            await this.persist(execution);

            console.log(
                `[TRANSFER-ENGINE] Started execution ${execution.id}`
            );

            // 5. Последовательно исполняем все этапы
            for (const plannedStage of plan.stages) {

                const source = this.servers.find(
                    server =>
                        server.id === plannedStage.sourceServerId
                );

                const destination = this.servers.find(
                    server =>
                        server.id === plannedStage.destinationServerId
                );

                if (!source || !destination) {
                    throw new Error(
                        `Server missing for stage ${plannedStage.order}`
                    );
                }

                // Получатель должен быть в списке безопасных серверов.
                if (!plan.eligibleServerIds.includes(destination.id)) {
                    throw new Error(
                        `Destination is not eligible: ${destination.id}`
                    );
                }

                // Повторно проверяем историю компрометации.
                const compromisedNow =
                    this.defenseController.getCompromisedServerIds();

                // Проверяем, не появились ли новые скомпрометированные узлы.
                const newlyCompromised = compromisedNow.filter(
                    serverId =>
                        !plan.compromisedServerIds.includes(serverId)
                );

                if (newlyCompromised.length > 0) {
                    throw new Error(
                        "Infrastructure changed during execution. " +
                        "Newly compromised servers: " +
                        newlyCompromised.join(", ")
                    );
                }

                // Скомпрометированный сервер не может быть получателем.
                if (compromisedNow.includes(destination.id)) {
                    throw new Error(
                        `Destination became compromised: ${destination.id}`
                    );
                }

                // Источник должен быть либо узлом эвакуации,
                // либо разрешённым безопасным сервером.
                if (
                    !plan.compromisedServerIds.includes(source.id) &&
                    !plan.eligibleServerIds.includes(source.id)
                ) {
                    throw new Error(
                        `Source is not allowed by transfer plan: ${source.id}`
                    );
                }

                if (!source.isRunning()) {
                    throw new Error(
                        `Source server is offline: ${source.id}`
                    );
                }

                if (!destination.isRunning()) {
                    throw new Error(
                        `Destination server is offline: ${destination.id}`
                    );
                }

                // Повторно проверяем источник перед передачей.
                // Для второго этапа здесь уже будут
                // присутствовать файлы, полученные на первом.
                const sourceInventory =
                    await this.inventoryManager.collect([source]);

                const sourceFiles =
                    sourceInventory.servers[0].files;

                if (
                    !this.matchesStageSource(
                        plannedStage,
                        sourceFiles
                    )
                ) {
                    throw new Error(
                        `Source inventory changed before stage ${plannedStage.order}`
                    );
                }

                const stageExecution: TransferStageExecution = {
                    order: plannedStage.order,

                    sourceServerId: source.id,
                    destinationServerId: destination.id,

                    startedAt: new Date().toISOString(),

                    status: "running",

                    expectedFileCount:
                        plannedStage.fileCount,

                    files: []
                };

                execution.stages.push(
                    stageExecution
                );

                await this.persist(execution);

                console.log(
                    `\n[TRANSFER-ENGINE] Stage ${plannedStage.order}: ` +
                    `${source.id} -> ${destination.id}`
                );

                // Передаём каждый файл отдельно
                for (const plannedFile of plannedStage.files) {

                    const receipt =
                        await this.transferManager.transferFileTo(
                            source,
                            destination,
                            plannedFile.fileName
                        );

                    // Проверяем, что фактическая передача соответствует плану.
                    if (
                        receipt.sourceServerId !== source.id ||
                        receipt.destinationServerId !== destination.id ||
                        receipt.sourceFileName !== plannedFile.fileName ||
                        receipt.bytes !== plannedFile.size ||
                        receipt.sha256 !== plannedFile.sha256
                    ) {
                        throw new Error(
                            `Transfer receipt does not match planned file: ${plannedFile.fileName}`
                        );
                    }

                    const executedFile: ExecutedTransferFile = {
                        receipt,

                        expectedDestinationName:
                            plannedFile.expectedDestinationName,

                        verified: false,

                        transferredAt:
                            new Date().toISOString()
                    };

                    stageExecution.files.push(
                        executedFile
                    );

                    execution.totalTransferredFiles++;

                    execution.totalTransferredBytes +=
                        receipt.bytes;

                    // Сохраняем полученное подтверждение сразу
                    await this.persist(execution);

                    // Проверяем, что принимающая сторона
                    // использовала ожидаемое уникальное имя
                    if (
                        receipt.destinationFileName !==
                        plannedFile.expectedDestinationName
                    ) {
                        throw new Error(
                            `Unexpected destination name for ${plannedFile.fileName}. ` +
                            `Expected ${plannedFile.expectedDestinationName}, ` +
                            `received ${receipt.destinationFileName}`
                        );
                    }
                }

                // 6. Проверяем фактическое содержимое
                // хранилища получателя
                const destinationInventory =
                    await this.inventoryManager.collect(
                        [destination]
                    );

                const receivedFiles =
                    destinationInventory.servers[0].files;

                for (const executedFile of stageExecution.files) {

                    const receipt = executedFile.receipt;

                    const receivedFile = receivedFiles.find(
                        file =>
                            file.name ===
                            receipt.destinationFileName
                    );

                    if (
                        !receivedFile ||
                        receivedFile.size !== receipt.bytes ||
                        receivedFile.sha256 !== receipt.sha256
                    ) {
                        throw new Error(
                            `Destination verification failed: ${receipt.destinationFileName}`
                        );
                    }

                    executedFile.verified = true;
                }

                stageExecution.status = "completed";

                stageExecution.completedAt =
                    new Date().toISOString();

                await this.persist(execution);

                console.log(
                    `[TRANSFER-ENGINE] Stage ${plannedStage.order} completed.`
                );
            }

            // 7. Собираем итоговую инвентаризацию
            const finalInventory =
                await this.inventoryManager.collect(
                    this.servers
                );

            execution.finalInventory = finalInventory;

            execution.archiveCandidates = plan.archiveCandidates;

            execution.status = "completed";

            execution.completedAt =
                new Date().toISOString();

            await this.persist(execution);

            console.log(
                `[TRANSFER-ENGINE] Execution ${execution.id} completed.`
            );

            return {
                status: "completed",
                execution
            };

        } catch (error) {

            const message = error instanceof Error
                ? error.message
                : "Unknown transfer execution error";

            console.error(
                "[TRANSFER-ENGINE] Execution failed:",
                message
            );

            if (!execution) {
                return {
                    status: "blocked",
                    reason: message
                };
            }

            const activeStage = execution.stages.find(
                stage => stage.status === "running"
            );

            if (activeStage) {
                activeStage.status = "failed";
                activeStage.error = message;
                activeStage.completedAt =
                    new Date().toISOString();
            }

            execution.status = "failed";
            execution.error = message;
            execution.completedAt = new Date().toISOString();

            try {
                await this.persist(execution);
            } catch (logError) {
                console.error(
                    "[TRANSFER-ENGINE] Failed to save execution error:",
                    logError
                );
            }

            return {
                status: "failed",
                execution
            };

        } finally {
            this.runningIncidents.delete(incidentId);
        }
    }

    // Проверяем конфигурацию и двустороннюю топологию.
    // Доступность отдельных серверов здесь не проверяем:
    // исключённые узлы может обходить TransferPlanner.
    private validateInfrastructure(): string | null {

        if (this.servers.length < 3) {
            return "At least three servers are required";
        }

        const serverIds = this.servers.map(server => server.id);

        if (new Set(serverIds).size !== serverIds.length) {
            return "Duplicate server IDs in infrastructure";
        }

        for (let i = 0; i < this.servers.length; i++) {

            const current = this.servers[i];

            const expectedPrevious =
                this.servers[i - 1] ?? null;

            const expectedNext =
                this.servers[i + 1] ?? null;

            const actualPrevious =
                current.getPreviousServer();

            const actualNext =
                current.getNextServer();

            if (
                (actualPrevious?.id ?? null) !==
                (expectedPrevious?.id ?? null)
            ) {
                return `Invalid previous connection at ${current.id}`;
            }

            if (
                (actualNext?.id ?? null) !==
                (expectedNext?.id ?? null)
            ) {
                return `Invalid next connection at ${current.id}`;
            }
        }

        return null;
    }

    // Сравнение первоначального снимка с текущим
    private sameInventory(
        expected: FileInventorySnapshot,
        actual: FileInventorySnapshot
    ): boolean {

        const normalize = (
            snapshot: FileInventorySnapshot
        ) => snapshot.servers
            .map(server => ({
                serverId: server.serverId,

                files: server.files
                    .map(file => ({
                        name: file.name,
                        size: file.size,
                        sha256: file.sha256
                    }))
                    .sort(
                        (a, b) => a.name.localeCompare(b.name)
                    )
            }))
            .sort(
                (a, b) =>
                    a.serverId.localeCompare(b.serverId)
            );

        return JSON.stringify(normalize(expected)) ===
            JSON.stringify(normalize(actual));
    }

    // Проверяем, что источник этапа содержит
    // именно ожидаемый набор файлов
    // Проверяем наличие всех файлов, необходимых текущему этапу.
    // Дополнительные файлы в хранилище источника разрешены.
    private matchesStageSource(
        stage: TransferPlan["stages"][number],
        actualFiles: FileInventorySnapshot["servers"][number]["files"]
    ): boolean {

        return stage.files.every(expected => {

            const actual = actualFiles.find(
                file => file.name === expected.fileName
            );

            if (!actual) {
                return false;
            }

            return (
                actual.size === expected.size &&
                actual.sha256 === expected.sha256
            );
        });
    }

        // Проверка актуальности плана
        // Проверяем, что пересчитанный план соответствует
        // первоначально подготовленным маршрутам.
        private samePlan(
            expected: TransferPlan,
            actual: TransferPlan
        ): boolean {

            const normalize = (plan: TransferPlan) => ({
                version: plan.version,

                compromisedServerIds:
                    [...plan.compromisedServerIds].sort(),

                eligibleServerIds:
                    [...plan.eligibleServerIds].sort(),

                archiveRequired: plan.archiveRequired,

                totalTransferItems: plan.totalTransferItems,
                totalTransferBytes: plan.totalTransferBytes,

                stages: plan.stages.map(stage => ({
                    order: stage.order,


                    sourceServerId: stage.sourceServerId,
                    destinationServerId: stage.destinationServerId,

                    fileCount: stage.fileCount,
                    totalBytes: stage.totalBytes,

                    files: stage.files.map(file => ({
                        fileName: file.fileName,
                        expectedDestinationName:
                            file.expectedDestinationName,

                        size: file.size,
                        sha256: file.sha256,

                        sourceServerId: file.sourceServerId,
                        destinationServerId: file.destinationServerId,


                        operation: file.operation,

                        destinationNameConflict:
                            file.destinationNameConflict,

                        conflictStrategy: file.conflictStrategy
                    }))
                }))
            });

    return JSON.stringify(normalize(expected)) ===
        JSON.stringify(normalize(actual));
}

        // Сохранение полного снимка состояния операции
        private async persist(
            execution: TransferExecutionRecord
        ): Promise<void> {

            await mkdir(path.dirname(this.logPath), {
                recursive: true
            });

            const entry: TransferExecutionLogEntry = {
                type: "execution_snapshot",
                execution
            };

            await appendFile(
                this.logPath,
                JSON.stringify(entry) + "\n",
                "utf8"
            );

            this.executions.set(
                execution.id,
                execution
            );
        }

        private ensureInitialized(): void {

            if (!this.initialized) {
                throw new Error(
                    "TransferExecutionEngine has not been initialized"
                );
            }
        }
    }
