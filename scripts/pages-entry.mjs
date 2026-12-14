import pelexWorker from "../worker.js";

export default {
  async fetch(request, env, ctx) {
    const response = await pelexWorker.fetch(request, env, ctx);
    if (response.status === 404 && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return response;
  }
};
