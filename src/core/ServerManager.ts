import { AccessMonitor } from "../security/AccessMonitor";
import { ThreatDetector } from "../security/ThreatDetector";
import {
    ServerNode,
    type ServerConfig
} from "../server/ServerNode";
import { DefenseController } from "../security/DefenseController";


export class ServerManager {
    private servers: ServerNode[] = [];

    constructor(
            configs: ServerConfig[],
            private readonly accessMonitor: AccessMonitor,
            private readonly threatDetector: ThreatDetector,
            private readonly defenseController: DefenseController
        ) {
        const ids = new Set<string>();
        const ports = new Set<number>();

        for (const config of configs) {
            if (!config.id || ids.has(config.id)) {
                throw new Error(
                    `Invalid or duplicate server ID: ${config.id}`
                );
            }

            if (
                !Number.isInteger(config.port) ||
                config.port < 1 ||
                config.port > 65535 ||
                ports.has(config.port)
            ) {
                throw new Error(
                    `Invalid or duplicate port: ${config.port}`
                );
            }

            ids.add(config.id);
            ports.add(config.port);
        }

       this.servers = configs.map(
            config => new ServerNode(
                config,
                this.accessMonitor,
                this.threatDetector,
                this.defenseController
            )
        );
    }

    public async startAll(): Promise<void> {
        console.log("[MANAGER] Starting infrastructure...\n");

        const startedServers: ServerNode[] = [];

        try {
            for (const server of this.servers) {
                await server.start();
                startedServers.push(server);
            }

            console.log("\n[MANAGER] All servers are operational.");
        } catch (error) {
            console.error("[MANAGER] Startup failed:", error);

            await Promise.all(
                startedServers.map(server => server.stop())
            );

            throw error;
        }
    }

    public async stopAll(): Promise<void> {
        console.log("\n[MANAGER] Stopping infrastructure...");

        await Promise.all(
            this.servers.map(server => server.stop())
        );

        console.log("[MANAGER] Infrastructure stopped.");
    }

    public getServers(): ServerNode[] {
        return [...this.servers];
    }
}