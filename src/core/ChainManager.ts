import { ServerNode } from "../server/ServerNode";

export class ChainManager {
    constructor(
        private readonly servers: ServerNode[]
    ) {}

    public buildChain(): void {
        if (this.servers.length < 3) {
            throw new Error(
                "At least three servers are required"
            );
        }

        for (let i = 0; i < this.servers.length; i++) {
            const currentServer = this.servers[i];

            const previousServer = this.servers[i - 1];
            const nextServer = this.servers[i + 1];

            currentServer.setPreviousServer(
                previousServer
                    ? {
                        id: previousServer.id,
                        url: previousServer.getBaseUrl()
                    }
                    : null
            );

            currentServer.setNextServer(
                nextServer
                    ? {
                        id: nextServer.id,
                        url: nextServer.getBaseUrl()
                    }
                    : null
            );
        }

        console.log("\n[CHAIN] Bidirectional topology created:");

        const topology = this.servers
            .map(server => server.id)
            .join(" <-> ");

        console.log(`[CHAIN] ${topology}\n`);
    }
}