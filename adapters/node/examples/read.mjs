// Read-client self test for the Node adapter.
import { OpenTrace } from "../index.js";

const ot = new OpenTrace();

const st = await ot.status();
if (st.capturing !== true) throw new Error("capture not on: " + JSON.stringify(st));

const flows = await ot.flows({ limit: 50 });
if (typeof flows.total !== "number") throw new Error("bad flows response");

const stats = await ot.stats();
const endpoints = await ot.endpoints();
const rules = await ot.rules();

console.log("  status ok, flows total =", flows.total);
console.log("  stats / endpoints / rules ok", typeof stats.total, Array.isArray(endpoints), typeof rules.filters);
