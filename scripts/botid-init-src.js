import { initBotId } from "botid/client/core";

initBotId({
  protect: [
    {
      path: "/api/spoofing-check",
      method: "GET",
    },
  ],
});
