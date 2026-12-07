import { readFile } from "node:fs/promises";
import path from "node:path";
import { ChainManager } from "./core/ChainManager";
import { ServerManager } from "./core/ServerManager";
import type { ServerConfig } from "./server/ServerNode";
import { TransferManager } from "./transfer/TransferManager";
import {
    AccessMonitor,
    type TrustedDevice
} from "./security/AccessMonitor";
import { ThreatDetector } from "./security/ThreatDetector";
import { DefenseController } from "./security/DefenseController";

import { DefensePolicy } from "./security/DefensePolicy";

import {
    DefenseOrchestrator
} from "./security/DefenseOrchestrator";

import {
    TransferExecutionEngine
} from "./transfer/TransferExecutionEngine";

async function main(): Promise<void> {
    try {
        // Читаем конфигурацию серверов
        const configPath = path.join(
            process.cwd(),
            "config",
            "servers.json"
        );

        const configFile = await readFile(
            configPath,
            "utf-8"
        );

        const serverConfigs =
            JSON.parse(configFile) as ServerConfig[];

        // Загружаем список доверенных устройств
        const devicesPath = path.join(
            process.cwd(),
            "config",
            "trusted-devices.json"
        );

        const devicesFile = await readFile(
            devicesPath,
            "utf-8"
        );

        const trustedDevices =
            JSON.parse(devicesFile) as TrustedDevice[];

        // Создаём механизм проверки доступа
        const accessMonitor = new AccessMonitor(
            trustedDevices,
            path.join(
                process.cwd(),
                "logs",
                "security-events.jsonl"
            )
        );

        // Создаём центральный контроллер защитного режима
        const defenseController = new DefenseController(
            path.join(
                process.cwd(),
                "logs",
                "defense-events.jsonl"
            )
        );

        // Восстанавливаем историю предыдущих инцидентов
        await defenseController.initialize();

        // Создаём систему обнаружения угроз
        const threatDetector = new ThreatDetector(
            {
                threshold: 5,
                windowMs: 60_000,
                logPath: path.join(
                    process.cwd(),
                    "logs",
                    "threat-events.jsonl"
                )
            },
            async (threat) => {
                await defenseController.registerThreat(threat);
            }
        );

        // Создаём менеджер инфраструктуры
        const manager = new ServerManager(
            serverConfigs,
            accessMonitor,
            threatDetector,
            defenseController
        );
        // Создаём динамическую цепочку
        const chainManager = new ChainManager(
            manager.getServers()
        );

        chainManager.buildChain();

        // Регистрируем известные серверы для проверки отправителей.
        const configuredServerIds = manager.getServers().map(
            server => server.id
        );

        for (const server of manager.getServers()) {
            server.registerKnownServerIds(configuredServerIds);
        }

        // Создаём политику защитных операций
        const defensePolicy = new DefensePolicy();

        // Создаём центральный оркестратор
        const defenseOrchestrator = new DefenseOrchestrator(
            defenseController,
            manager.getServers(),
            defensePolicy,
            path.join(
                process.cwd(),
                "logs",
                "defense-execution-events.jsonl"
            )
        );

        // Восстанавливаем историю предыдущих операций
        await defenseOrchestrator.initialize();

        // Регистрируем оркестратор на каждом сервере
        for (const server of manager.getServers()) {

            server.registerDefenseExecutionHandler(
                incidentId =>
                    defenseOrchestrator.execute(incidentId),

                () =>
                    defenseOrchestrator.getExecutions()
            );
        }


        // Инициализируем механизм передачи файлов
        const transferManager = new TransferManager();

        // Регистрируем обработчик передачи для каждого сервера
        for (const server of manager.getServers()) {
            server.registerTransferHandler(
        (fileNames) =>
            transferManager.transferFiles(server, fileNames)
            );
        }

        // Создаём движок фактического исполнения передач
        const transferExecutionEngine = new TransferExecutionEngine(
            defenseController,
            manager.getServers(),
            transferManager,

            // Получаем ранее подготовленную симуляцию
            (incidentId, simulationId) =>
                defenseOrchestrator.getPreparedExecution(
                    incidentId,
                    simulationId
                ),

            path.join(
                process.cwd(),
                "logs",
                "transfer-execution-events.jsonl"
            )
        );

        // Восстанавливаем историю фактических передач
        await transferExecutionEngine.initialize();

        // Регистрируем новый механизм на всех серверах
        for (const server of manager.getServers()) {

            server.registerTransferExecutionHandler(
                (incidentId, simulationId) =>
                    transferExecutionEngine.execute(
                        incidentId,
                        simulationId
                    ),

                () =>
                    transferExecutionEngine.getExecutions()
            );
        }
        
        // Запускаем все серверы
        await manager.startAll();

        // Обработка завершения программы
        let shuttingDown = false;

        const shutdown = async (): Promise<void> => {
            if (shuttingDown) return;

            shuttingDown = true;

            await manager.stopAll();

            process.exitCode = 0;
        };

        process.on("SIGINT", () => {
            void shutdown();
        });

        process.on("SIGTERM", () => {
            void shutdown();
        });

    } catch (error) {
        console.error("[SYSTEM] Initialization error:", error);
        process.exitCode = 1;
    }
}

void main();