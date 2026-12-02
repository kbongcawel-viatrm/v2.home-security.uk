export default {
  async fetch(request, env) {
    // Service binding is available for future request inspection without
    // changing the current static homepage response path.
    return env.ASSETS.fetch(request);
  }
};