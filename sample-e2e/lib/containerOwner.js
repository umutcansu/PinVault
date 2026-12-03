// Whether a test server container belongs to THIS checkout.
//
// A container name or a port alone proves nothing: another checkout of the
// suite (PinVault Cloud carries a copy) uses the same default names, and other
// projects on this machine listen on nearby ports (6750 belonged to another
// stack). Seen on 2026-12-03: a run from the other checkout took another
// project's server on 6750 for its fresh host because a container with the
// expected NAME was running (ours, on 6950), and its teardown removed our
// container by name.
//
// Docker Compose labels every container with the folder it was started from
// (com.docker.compose.project.working_dir). A container is ours only when that
// folder is the one this checkout uses and it publishes the port we talk to.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const WORKING_DIR = 'com.docker.compose.project.working_dir';
const PROJECT = 'com.docker.compose.project';

function real(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

function docker(args) {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 30_000 }).trim();
}

/** { running, project, dir } of [container], or null when there is no such container. */
function inspect(container) {
  try {
    const out = docker(['inspect', '-f', `{{.State.Running}}|{{index .Config.Labels "${PROJECT}"}}|{{index .Config.Labels "${WORKING_DIR}"}}`, container]);
    const [running, project, dir] = out.split('|');
    return { running: running === 'true', project, dir };
  } catch {
    return null;
  }
}

/** The host ports [container] publishes for [internalPort] (e.g. "8080/tcp"). */
function publishedPorts(container, internalPort = '8080/tcp') {
  try {
    return docker(['port', container, internalPort])
      .split('\n')
      .map((line) => Number(line.trim().split(':').pop()))
      .filter((n) => Number.isFinite(n) && n > 0);
  } catch {
    return [];
  }
}

/**
 * Null when [container] runs from [dir] and publishes [port] for [internalPort];
 * otherwise a sentence that says what is wrong (no such container, stopped,
 * started from another folder, or serving another port).
 */
function problem({ container, dir, port, internalPort = '8080/tcp' }) {
  const info = inspect(container);
  if (!info) return `there is no container named ${container}`;
  if (!info.dir) return `container ${container} was not started by Docker Compose (no working-folder label), so it is not this checkout's`;
  if (real(info.dir) !== real(dir)) return `container ${container} belongs to ${info.dir}, not to this checkout's ${dir}`;
  if (!info.running) return `container ${container} is not running`;
  const ports = publishedPorts(container, internalPort);
  if (!ports.includes(port)) {
    return `container ${container} publishes ${ports.length ? ports.join(', ') : 'no port'} for ${internalPort}, not ${port}: what answers on ${port} is another server`;
  }
  return null;
}

/** Whether [container] exists and was started from a folder other than [dir]. */
function belongsElsewhere(container, dir) {
  const info = inspect(container);
  return !!info && !!info.dir && real(info.dir) !== real(dir);
}

/** Whether [container] exists and was started by Docker Compose from [dir]. */
function belongsHere(container, dir) {
  const info = inspect(container);
  return !!info && !!info.dir && real(info.dir) === real(dir);
}

/** The working folders of containers in compose project [project] that are not [dir]. */
function projectFoldersElsewhere(project, dir) {
  try {
    const out = docker(['ps', '-a', '--filter', `label=${PROJECT}=${project}`, '--format', `{{.Label "${WORKING_DIR}"}}`]);
    return [...new Set(out.split('\n').filter(Boolean))].filter((d) => real(d) !== real(dir));
  } catch {
    return [];
  }
}

module.exports = { inspect, publishedPorts, problem, belongsHere, belongsElsewhere, projectFoldersElsewhere };
