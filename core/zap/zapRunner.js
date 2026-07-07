'use strict';

const path = require('path');
const yaml = require('js-yaml');
const { run, checkBinaryAvailable, withRetry } = require('../utils/exec');
const { writeText, readJson, exists } = require('../utils/fsHelpers');
const { buildZapPlan } = require('./zapPlanBuilder');
const { Logger } = require('../utils/logger');

const log = new Logger('zap');

/**
 * Orchestrates OWASP ZAP in headless Automation Framework mode.
 * Supports two execution modes (config.zap.mode):
 *  - "docker": runs `zaproxy/zap-stable` via the docker CLI (default, no
 *              local ZAP install required)
 *  - "local":  runs a local `zap.sh` / `zap.bat` on PATH
 */
class ZapRunner {
  constructor(config, authManager, runOutputDir) {
    this.config = config;
    this.authManager = authManager;
    this.runOutputDir = runOutputDir;
  }

  async isAvailable() {
    if (this.config.zap.mode === 'docker') {
      return checkBinaryAvailable('docker', '--version');
    }
    return checkBinaryAvailable('zap.sh', '-version');
  }

  writePlanFile(target, endpointsFile) {
    const plan = buildZapPlan({
      target,
      config: this.config,
      authManager: this.authManager,
      endpointsFile,
      runOutputDir: '/zap/wrk' // path as seen inside the container
    });

    const planYaml = yaml.dump(plan, { noRefs: true, lineWidth: 120 });
    const planPath = path.join(this.runOutputDir, 'zap-plan.yaml');
    writeText(planPath, planYaml);
    log.info(`Generated ZAP automation plan at ${planPath}`);
    return planPath;
  }

  async run(target, endpointsFile) {
    const available = await this.isAvailable();
    if (!available) {
      log.warn(
        `ZAP execution backend ("${this.config.zap.mode}") not available. Skipping ZAP scan (results will be incomplete).`
      );
      log.warn('Install Docker (https://docker.com) or ZAP (https://www.zaproxy.org/download/) to enable this step.');
      return { reportPath: null, sarifPath: null, skipped: true };
    }

    const planPath = this.writePlanFile(target, '/zap/wrk/master-endpoints.txt');

    log.info(`Running OWASP ZAP against ${target} (passive=${this.config.zap.passiveScan}, active=${this.config.zap.activeScan})`);

    if (this.config.zap.mode === 'docker') {
      await this.runDocker(planPath);
    } else {
      await this.runLocal(planPath);
    }

    const reportPath = path.join(this.runOutputDir, 'zap-report.json');
    const sarifPath = path.join(this.runOutputDir, 'zap-report.sarif.json');

    if (!exists(reportPath)) {
      log.warn('ZAP did not produce the expected JSON report. Continuing with empty ZAP findings.');
      return { reportPath: null, sarifPath: null, skipped: true };
    }

    log.success('ZAP scan complete.');
    return { reportPath, sarifPath: exists(sarifPath) ? sarifPath : null, skipped: false };
  }

  async runDocker(planPath) {
    const args = [
      'run', '--rm',
      '-v', `${this.runOutputDir}:/zap/wrk:rw`,
      this.config.zap.dockerImage || 'zaproxy/zap-stable',
      'zap.sh', '-cmd',
      '-autorun', `/zap/wrk/${path.basename(planPath)}`
    ];

    await withRetry(() => run('docker', args, { timeoutMs: 60 * 60 * 1000 }), {
      retries: 1,
      label: 'zap docker scan'
    });
  }

  async runLocal(planPath) {
    const args = ['-cmd', '-autorun', planPath];
    await withRetry(() => run('zap.sh', args, { timeoutMs: 60 * 60 * 1000 }), {
      retries: 1,
      label: 'zap local scan'
    });
  }
}

module.exports = { ZapRunner };
