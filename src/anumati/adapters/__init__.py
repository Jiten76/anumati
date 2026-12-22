"""Adapters: Anumati's check in front of public test environments (M2 to M5).

Each adapter maps a venue's request to Anumati's action, decides it with the real
check() and durable log, and forwards only allows. Testnet, paper and sandbox
environments only: no adapter can reach a production endpoint.
"""
