import express, { type Express } from "express";
import type { Server } from "node:http";
import path from "node:path";
import { mkdir, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { INTERNAL_API_TOKEN } from "../security/internalToken";
import { AccessMonitor } from "../security/AccessMonitor";
import { ThreatDetector } from "../security/ThreatDetector";
import { DefenseController } from "../security/DefenseController";
import type {
    DefenseExecution,
    DefenseExecutionResult
} from "../security/DefenseOrchestrator";

import type {
    TransferExecutionRecord,
    TransferExecutionResult
} from "../transfer/TransferExecutionEngine";

export interface ServerConfig {
    id: string;
    port: number;
}

export interface ServerLink {
    id: string;
    url: string;
}

export class ServerNode {
    private app: Express;
    private httpServer?: Server;

    private previousServer: ServerLink | null = null;
    private nextServer: ServerLink | null = null;
    private readonly knownServerIds = new Set<string>();

    private transferHandler?: (fileNames: string[]) => Promise<void>;

    private defenseExecutionHandler?: (
        incidentId: string
    ) => Promise<DefenseExecutionResult>;

    private defenseExecutionsProvider?: () => DefenseExecution[];

    private transferExecutionHandler?: (
        incidentId: string,
        simulationId: string
    ) => Promise<TransferExecutionResult>;

    private transferExecutionsProvider?: () =>
        TransferExecutionRecord[];

    private readonly storageDir: string;

    constructor(
    private readonly config: ServerConfig,
    private readonly accessMonitor: AccessMonitor,
    private readonly threatDetector: ThreatDetector,
    private readonly defenseController: DefenseController
    ) {
        this.app = express();

        this.storageDir = path.resolve(
            process.cwd(),
            "storage",
            config.id
        );

        this.configureRoutes();
    }

    public get id(): string {
        return this.config.id;
    }

    public get port(): number {
        return this.config.port;
    }

    public isRunning(): boolean {
        return this.httpServer?.listening === true;
    }

    public get storageDirectory(): string {
        return this.storageDir;
    }

    public getPreviousServer(): ServerLink | null {
    return this.previousServer;
}

    public setPreviousServer(server: ServerLink | null): void {
        this.previousServer = server;
    }

    public getNextServer(): ServerLink | null {
        return this.nextServer;
    }

    public setNextServer(server: ServerLink | null): void {
        this.nextServer = server;
    }

    public registerKnownServerIds(serverIds: string[]): void {

    const uniqueIds = new Set(serverIds);

    if (
        uniqueIds.size !== serverIds.length ||
        !uniqueIds.has(this.config.id)
    ) {
        throw new Error(
            `Invalid server registry for ${this.config.id}`
        );
    }

    this.knownServerIds.clear();

    for (const serverId of uniqueIds) {
        this.knownServerIds.add(serverId);
    }
}

    public getBaseUrl(): string {
        return `http://127.0.0.1:${this.config.port}`;
    }

    public registerTransferHandler(
        handler: (fileNames: string[]) => Promise<void>
    ): void {
        this.transferHandler = handler;
    }

    public registerDefenseExecutionHandler(
        handler: (
            incidentId: string
        ) => Promise<DefenseExecutionResult>,

        executionsProvider: () => DefenseExecution[]
    ): void {

        this.defenseExecutionHandler = handler;

        this.defenseExecutionsProvider =
            executionsProvider;
    }

    public registerTransferExecutionHandler(
    handler: (
        incidentId: string,
        simulationId: string
    ) => Promise<TransferExecutionResult>,

        executionsProvider: () => TransferExecutionRecord[]
    ): void {

        this.transferExecutionHandler = handler;

        this.transferExecutionsProvider =
            executionsProvider;
    }


    private configureRoutes(): void {
        this.app.use(express.json());
        // Проверка доступа устройства
        this.app.post("/client/access", async (req, res) => {

            const deviceId = req.header("x-device-id") ?? "";
            const deviceToken = req.header("x-device-token") ?? "";

            // Проверяем устройство
            const result = this.accessMonitor.checkDevice(
                deviceId,
                deviceToken
            );

            // Формируем событие безопасности
            const event = {
                timestamp: new Date().toISOString(),
                serverId: this.config.id,
                deviceId: deviceId ? deviceId.slice(0, 128) : null,
                remoteAddress: req.socket.remoteAddress ?? null,
                authorized: result.authorized,
                reason: result.reason
            };

            // Записываем событие
            try {
                await this.accessMonitor.recordAttempt(event);
            } catch (error) {
                console.error("[SECURITY] Failed to write event:", error);

                res.status(500).json({
                    error: "Security event logging failed"
                });

                return;
            }

            // Анализируем событие на предмет подозрительной активности
            try {
                const threat = await this.threatDetector.analyze(event);

                if (threat) {
                    console.warn(
                        `[THREAT] Detected on ${this.config.id}: ` +
                        `${threat.attempts} failed attempts from ${threat.sourceAddress}`
                    );
                }

            } catch (error) {
                console.error(
                    "[THREAT] Analysis failed:",
                    error
                );
            }

            // Если устройство не одобрено
            if (!result.authorized) {

                console.warn(
                    `[SECURITY] Unauthorized device detected on ${this.config.id}`
                );

                res.status(401).json({
                    status: "denied",
                    serverId: this.config.id,
                    reason: result.reason
                });

                return;
            }

            // Если устройство одобрено
            res.json({
                status: "approved",
                serverId: this.config.id,
                deviceId
            });
        });
        // Проверка состояния сервера
        this.app.get("/health", (_req, res) => {
            res.json({
                status: "online",
                serverId: this.config.id,
                port: this.config.port
            });
        });

        // Общая информация
        this.app.get("/", (_req, res) => {
            res.json({
                message: "Data Protection Server",
                id: this.config.id
            });
        });

        // Информация о цепочке
        this.app.get("/chain", (_req, res) => {
            res.json({
                serverId: this.config.id,
                previous: this.previousServer,
                next: this.nextServer
            });
        });


        // Получение информации об инцидентах
        this.app.get(
            "/admin/defense/incidents",
            (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                res.json({
                    status: "ok",
                    ...this.defenseController.getSnapshot()
                });
            }
        );

        // Принятие решения по инциденту
        this.app.post(
            "/admin/defense/incidents/:id/decision",
            async (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                const decision: unknown =
                    req.body?.decision;

                if (
                    decision !== "confirm" &&
                    decision !== "dismiss"
                ) {
                    res.status(400).json({
                        error: "Decision must be confirm or dismiss"
                    });

                    return;
                }

                const rawAffectedServerIds: unknown =
                    req.body?.affectedServerIds;

                let affectedServerIds: string[] = [];

                if (decision === "confirm") {

                    if (
                        !Array.isArray(rawAffectedServerIds) ||
                        rawAffectedServerIds.length === 0 ||
                        !rawAffectedServerIds.every(
                            (id: unknown) =>
                                typeof id === "string" &&
                                id.trim().length > 0 &&
                                id.trim().length <= 128
                        )
                    ) {
                        res.status(400).json({
                            error: "Confirmation requires affectedServerIds array"
                        });

                        return;
                    }

                    affectedServerIds = Array.from(
                        new Set(
                            rawAffectedServerIds.map(
                                (id: string) => id.trim()
                            )
                        )
                    );
                }


                const operatorId = (
                    req.header("x-operator-id") ??
                    "local-admin"
                ).slice(0, 128);

                try {
                    const result =
                        await this.defenseController.decideIncident(
                            req.params.id,
                            decision,
                            operatorId,
                            affectedServerIds
                        );

                    if (result.status === "not_found") {
                        res.status(404).json({
                            error: "Incident not found"
                        });

                        return;
                    }

                    if (result.status === "already_decided") {
                        res.status(409).json({
                            error: "Incident has already been decided",
                            incident: result.incident
                        });

                        return;
                    }

                    res.json({
                        status: "updated",
                        incident: result.incident,
                        compromisedServerIds:
                        this.defenseController.getCompromisedServerIds()
                    });

                } catch (error) {
                    console.error(
                        "[DEFENSE] Decision error:",
                        error
                    );

                    res.status(500).json({
                        error: "Failed to update incident"
                    });
                }
            }
        );

        // Получение истории защитных операций
        this.app.get(
            "/admin/defense/executions",
            (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                if (!this.defenseExecutionsProvider) {
                    res.status(503).json({
                        error: "Defense orchestrator unavailable"
                    });

                    return;
                }

                res.json({
                    status: "ok",
                    executions: this.defenseExecutionsProvider()
                });
            }
        );

        // Получение истории компрометации серверов
        this.app.get(
            "/admin/defense/compromised-servers",
            (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                res.json({
                    status: "ok",
                    compromisedServers:
                        this.defenseController.getCompromisedServerIds(),
                    history:
                        this.defenseController.getCompromiseHistory()
                });
            }
        );

// Запуск предварительной проверки защитной операции
        this.app.post(
            "/admin/defense/incidents/:id/execute",
            async (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                if (!this.defenseExecutionHandler) {
                    res.status(503).json({
                        error: "Defense orchestrator unavailable"
                    });

                    return;
                }

                try {

                    const result =
                        await this.defenseExecutionHandler(
                            req.params.id
                        );

                    switch (result.status) {

                        case "completed":
                            res.json(result);
                            return;

                        case "blocked":
                            res.status(409).json(result);
                            return;

                        case "not_found":
                            res.status(404).json(result);
                            return;

                        case "not_confirmed":
                            res.status(409).json(result);
                            return;

                        case "already_executed":
                            res.status(409).json(result);
                            return;

                        case "already_running":
                            res.status(409).json(result);
                            return;
                    }

                } catch (error) {

                    console.error(
                        "[ORCHESTRATOR] Execution error:",
                        error
                    );

                    res.status(500).json({
                        error: "Defense execution failed"
                    });
                }
            }
        );



        // Просмотр истории фактических передач
        this.app.get(
            "/admin/defense/transfer-executions",
            (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                if (!this.transferExecutionsProvider) {
                    res.status(503).json({
                        error: "Transfer execution engine unavailable"
                    });

                    return;
                }

                res.json({
                    status: "ok",
                    executions: this.transferExecutionsProvider()
                });
            }
        );

        // Явное разрешение администратора на копирование файлов
        this.app.post(
            "/admin/defense/incidents/:id/execute-transfer",
            async (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                if (!this.transferExecutionHandler) {
                    res.status(503).json({
                        error: "Transfer execution engine unavailable"
                    });

                    return;
                }

                const simulationId: unknown =
                    req.body?.simulationId;

                if (
                    typeof simulationId !== "string" ||
                    !simulationId.trim()
                ) {
                    res.status(400).json({
                        error: "Valid simulationId is required"
                    });

                    return;
                }

                try {

                    const result =
                        await this.transferExecutionHandler(
                            req.params.id,
                            simulationId
                        );

                    switch (result.status) {

                        case "completed":
                            res.json(result);
                            return;

                        case "failed":
                            res.status(500).json(result);
                            return;

                        case "blocked":
                            res.status(409).json(result);
                            return;

                        case "not_found":
                            res.status(404).json(result);
                            return;

                        case "not_confirmed":
                            res.status(409).json(result);
                            return;

                        case "simulation_not_found":
                            res.status(404).json(result);
                            return;

                        case "already_executed":
                            res.status(409).json(result);
                            return;

                        case "already_running":
                            res.status(409).json(result);
                            return;
                    }

                } catch (error) {

                    console.error(
                        "[TRANSFER-ENGINE] API error:",
                        error
                    );

                    res.status(500).json({
                        error: "Transfer execution failed"
                    });
                }
            }
        );


        // Приём файла от другого сервера
        // Приём файлов от других серверов.
        this.app.post(
            "/internal/files",

            // Проверяем отправителя и получателя до чтения тела запроса.
            (req, res, next) => {

                const internalToken =
                    req.header("x-internal-token");

                if (internalToken !== INTERNAL_API_TOKEN) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });

                    return;
                }

                const sourceServerId =
                    req.header("x-source-server-id");

                if (
                    !sourceServerId ||
                    sourceServerId.trim() !== sourceServerId
                ) {
                    res.status(400).json({
                        error: "Source server ID is required"
                    });

                    return;
                }

                if (
                    sourceServerId === this.config.id ||
                    !this.knownServerIds.has(sourceServerId)
                ) {
                    res.status(403).json({
                        error: "Unknown or invalid source server"
                    });

                    return;
                }

                // Скомпрометированный сервер не может принимать файлы.
                // При этом он может оставаться источником для эвакуации.
                const compromisedServerIds =
                    this.defenseController.getCompromisedServerIds();

                if (
                    compromisedServerIds.includes(this.config.id)
                ) {
                    res.status(403).json({
                        error: "Compromised server cannot receive files",
                        serverId: this.config.id
                    });

                    return;
                }

                next();
            },

            express.raw({
                type: "application/octet-stream",
                limit: "10mb"
            }),

            async (req, res) => {

                const encodedName =
                    req.header("x-file-name");

                if (
                    !encodedName ||
                    !Buffer.isBuffer(req.body)
                ) {
                    res.status(400).json({
                        error: "Invalid file data"
                    });

                    return;
                }

                let originalName: string;

                try {
                    originalName = decodeURIComponent(encodedName);

                } catch {
                    res.status(400).json({
                        error: "Invalid encoded file name"
                    });

                    return;
                }

                if (
                    !originalName ||
                    originalName !== originalName.trim() ||
                    originalName === "." ||
                    originalName === ".." ||
                    originalName.includes("/") ||
                    originalName.includes("\\") ||
                    originalName.includes("\0") ||
                    /[\u0000-\u001f]/.test(originalName)
                ) {
                    res.status(400).json({
                        error: "Invalid file name"
                    });

                    return;
                }

                const fileData: Buffer = req.body;

                const expectedHash =
                    req.header("x-file-sha256");

                if (
                    !expectedHash ||
                    !/^[a-f0-9]{64}$/i.test(expectedHash)
                ) {
                    res.status(400).json({
                        error: "Invalid SHA-256 header"
                    });

                    return;
                }

                try {

                    // Проверяем содержимое полученного файла.
                    const receivedHash = createHash("sha256")
                        .update(fileData)
                        .digest("hex");

                    if (receivedHash !== expectedHash.toLowerCase()) {
                        res.status(400).json({
                            error: "File integrity check failed"
                        });

                        return;
                    }

            // Сохраняем файл, не перезаписывая существующие.
            const savedName =
                await this.saveFileWithoutOverwrite(
                    originalName,
                    fileData
                );

            res.status(201).json({
                status: "saved",
                serverId: this.config.id,
                fileName: savedName,
                bytes: fileData.length,
                sha256: receivedHash
            });

        } catch (error) {

            console.error(
                "[FILE] Save error:",
                error
            );

            res.status(500).json({
                error: error instanceof Error
                    ? error.message
                    : "File saving failed"
            });
        }
    }
    );

        // Ручной запуск передачи файлов следующему серверу
        this.app.post(
            "/admin/transfer-to-next",
            async (req, res) => {

                if (
                    req.header("x-internal-token") !==
                    INTERNAL_API_TOKEN
                ) {
                    res.status(401).json({
                        error: "Unauthorized"
                    });
                    return;
                }

                if (!this.transferHandler) {
                    res.status(503).json({
                        error: "Transfer handler unavailable"
                    });
                    return;
                }

                const fileNames: unknown = req.body?.fileNames;

                if (
                    !Array.isArray(fileNames) ||
                    fileNames.length === 0 ||
                    !fileNames.every(
                        (name: unknown) =>
                            typeof name === "string" &&
                            name.trim().length > 0 &&
                            !name.includes("/") &&
                            !name.includes("\\") &&
                            name !== "." &&
                            name !== ".."
                    )
                ) {
                    res.status(400).json({
                        error: "Specify valid fileNames array"
                    });
                    return;
                }

                try {
                    await this.transferHandler(fileNames);

                    res.json({
                        status: "completed",
                        serverId: this.config.id,
                        transferredFiles: fileNames
                    });

                } catch (error) {
                    console.error("[TRANSFER] Error:", error);

                    res.status(500).json({
                        error: error instanceof Error
                            ? error.message
                            : "Unknown transfer error"
                    });
                }
            }
        );
    }

    private async saveFileWithoutOverwrite(
            originalName: string,
            data: Buffer
        ): Promise<string> {

            const safeName = originalName.trim();

            // Не исправляем потенциально опасные пути автоматически,
            // а отклоняем их.
            if (
                !safeName ||
                safeName !== originalName ||
                safeName === "." ||
                safeName === ".." ||
                safeName.includes("/") ||
                safeName.includes("\\") ||
                safeName.includes("\0") ||
                /[\u0000-\u001f]/.test(safeName)
            ) {
                throw new Error("Invalid file name");
            }

            const extension = path.extname(safeName);

            const baseName = extension
                ? safeName.slice(0, -extension.length)
                : safeName;

            // wx гарантирует, что существующий файл не будет перезаписан.
            for (let index = 0; index < 10000; index++) {

                const candidate = index === 0
                    ? safeName
                    : `${baseName} (${index})${extension}`;

                const destination = path.join(
                    this.storageDir,
                    candidate
                );

                try {

                    await writeFile(destination, data, {
                        flag: "wx"
                    });

                    return candidate;

                } catch (error) {

                    const code =
                        (error as NodeJS.ErrnoException).code;

                    if (code !== "EEXIST") {
                        throw error;
                    }
                }
            }

            throw new Error(
                "Unable to find an available file name"
            );
        }

    public async start(): Promise<void> {

        // Создаём индивидуальную папку сервера
        await mkdir(this.storageDir, {
            recursive: true
        });

        await new Promise<void>((resolve, reject) => {

            const server = this.app.listen(
                this.config.port,
                "127.0.0.1",
                () => {

                    this.httpServer = server;

                    console.log(
                        `[SERVER] ${this.config.id} started on port ${this.config.port}`
                    );

                    resolve();
                }
            );

            server.once("error", reject);
        });
    }

    public stop(): Promise<void> {
        return new Promise((resolve, reject) => {

            if (!this.httpServer) {
                resolve();
                return;
            }

            this.httpServer.close((error) => {

                if (error) {
                    reject(error);
                    return;
                }

                console.log(
                    `[SERVER] ${this.config.id} stopped`
                );

                this.httpServer = undefined;

                resolve();
            });
        });
    }
}