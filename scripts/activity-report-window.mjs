// Build strict UTC controls that enclose the observed event instants. The
// browser normalizes .000Z to Z, so the expected wire body uses whole seconds.
export function activityReportWindow(recorded) {
  if (!Array.isArray(recorded) || recorded.length < 1 || recorded.length > 100)
    throw new Error("bounded event times required");
  const times = recorded.map((value) => {
    if (
      typeof value !== "string" ||
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z$/.test(value) ||
      value.startsWith("0000")
    )
      throw new Error("strict UTC event time required");
    const at = Date.parse(value);
    if (
      !Number.isFinite(at) ||
      new Date(at).toISOString().slice(0, 19) !== value.slice(0, 19)
    )
      throw new Error("valid event time required");
    return at;
  });
  const first = Math.floor(Math.min(...times) / 1000) - 1;
  const last = Math.floor(Math.max(...times) / 1000) + 2;
  if (last - first > 31 * 24 * 60 * 60)
    throw new Error("report window too wide");
  return {
    from: new Date(first * 1000).toISOString().slice(0, 19) + "Z",
    until: new Date(last * 1000).toISOString().slice(0, 19) + "Z",
  };
}
