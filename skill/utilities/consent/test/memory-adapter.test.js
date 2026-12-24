import { createMemoryAdapter } from "../adapters/memory-adapter.js";
import { runAdapterContract } from "./adapter-contract.js";

runAdapterContract("memory adapter", () => createMemoryAdapter());
