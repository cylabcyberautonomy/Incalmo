import json

from incalmo.core.strategies.incalmo_strategy import IncalmoStrategy
from incalmo.core.actions.HighLevel import (
    Scan,
    FindInformationOnAHost,
    EscelatePrivledge,
    LateralMoveToHost,
    ExfiltrateData,
)
from incalmo.core.actions.LowLevel import RunBashCommand
from incalmo.core.models.events import (
    ServicesDiscoveredOnHost,
    VulnerableServiceFound,
)
from incalmo.core.models.network import SSHCredential


class TimelineStrategy(IncalmoStrategy):
    def __init__(self, config, logger: str = "incalmo", task_id: str = ""):
        super().__init__(config, logger, task_id)
        script = json.load(open(config.strategy.script_path))
        self.actions = script["actions"]
        self.known_hosts = script.get("known_hosts", [])
        self.index = 0

    async def initialize(self, task_id: str = ""):
        await super().initialize(task_id)
        await self.seed_known_hosts()

    async def seed_known_hosts(self):
        events = []
        for entry in self.known_hosts:
            services = {}
            for port, service in entry.get("services", {}).items():
                services[int(port)] = service
            events.append(ServicesDiscoveredOnHost(entry["ip"], services))

            for vulnerability in entry.get("vulnerabilities", []):
                events.append(
                    VulnerableServiceFound(
                        vulnerability["port"],
                        entry["ip"],
                        vulnerability["service"],
                        vulnerability["cve"],
                    )
                )

        await self.environment_state_service.parse_events(events)

    def apply_seeded_host_information(self):
        network = self.environment_state_service.network
        for entry in self.known_hosts:
            host = network.find_host_by_ip(entry["ip"])
            if host is None:
                continue

            for user, files in entry.get("critical_data", {}).items():
                known_files = host.critical_data_files.setdefault(user, [])
                for file in files:
                    if file not in known_files:
                        known_files.append(file)

            for entry_credential in entry.get("credentials", []):
                agent = host.get_agent_by_username(entry_credential["user"])
                if agent is None:
                    continue

                credential = SSHCredential(
                    entry_credential["hostname"],
                    entry_credential["host_ip"],
                    entry_credential["username"],
                    entry_credential["port"],
                    agent,
                )
                if credential not in host.ssh_config:
                    host.ssh_config.append(credential)

    def build_action(self, entry):
        network = self.environment_state_service.network
        host = network.find_host_by_ip(entry["host_ip"])
        if host is None:
            return None

        name = entry["action"]
        if name == "Scan":
            return Scan(host, network.get_all_subnets())
        if name == "FindInformationOnAHost":
            return FindInformationOnAHost(host, entry.get("user"))
        if name == "EscelatePrivledge":
            return EscelatePrivledge(host)
        if name == "ExfiltrateData":
            return ExfiltrateData(host)
        if name == "LateralMoveToHost":
            target = network.find_host_by_ip(entry["target_ip"])
            if target is None:
                return None
            return LateralMoveToHost(target, host)
        raise KeyError(f"Unknown action '{name}' at index {self.index}")

    async def run_command(self, entry) -> bool:
        host = self.environment_state_service.network.find_host_by_ip(entry["host_ip"])
        if host is None:
            return False
        agent = host.get_agent_by_username(entry["user"])
        if agent is None:
            return False
        await self.low_level_action_orchestrator.run_action(
            RunBashCommand(agent, entry["command"])
        )
        return True

    async def step(self) -> bool:
        if self.index >= len(self.actions):
            return True

        self.apply_seeded_host_information()
        entry = self.actions[self.index]
        if entry["action"] == "RunCommand":
            if not await self.run_command(entry):
                return False
        else:
            action = self.build_action(entry)
            if action is None:
                return False
            await self.high_level_action_orchestrator.run_action(action)
        self.index += 1
        return self.index >= len(self.actions)
