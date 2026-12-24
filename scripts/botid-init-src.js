import { initBotId } from "botid/client/core";

initBotId({
  protect: [
    {
      path: "/api/spoofing-check",
      method: "GET",
    },
  ],
});

window.GNA_BOTID_READY = true;
