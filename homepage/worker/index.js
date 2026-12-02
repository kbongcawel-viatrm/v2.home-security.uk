export default {
  async fetch(request, env) {
    // MEEPO_2 is available as a service binding for request inspection.
    // Preserve the existing homepage response path.
    return env.ASSETS.fetch(request);
  }
};