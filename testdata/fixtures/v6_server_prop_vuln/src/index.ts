import "./singleton_tool.js";
import { registerOptionsTools } from "./helpers.js";
import { ExecTools } from "./registrar.js";
import { createAppServer } from "./server.js";

const app = createAppServer();
registerOptionsTools({ server: app });
new ExecTools(app).register();
