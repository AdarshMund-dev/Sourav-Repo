'use strict';

const path = require('path');
const { run, checkBinaryAvailable, withRetry } = require('../utils/exec');
const { readLines, writeJson } = require('../utils/fsHelpers');
const { Logger } = require('../utils/logger');

const log = new Logger('katana');

/**
 * Runs Katana against the target and returns a structured list of
 * discovered URLs/endpoints. Requires the `katana` binary on PATH
 * (https://github.com/projectdiscovery/katana).
 */
class KatanaRunner {
  constructor(config, authManager, runOutputDir) {
    this.config = config.crawler.katana;
    this.authManager = authManager;
    this.runOutputDir = runOutputDir;
  }

  async isAvailable() {
    return checkBinaryAvailable('katana', '-version');
  }

  buildArgs(target) {
    const outFile = path.join(this.runOutputDir, 'katana-urls.txt');
    const args = [
      '-u', target,
      '-d', String(this.config.depth || 3),
      '-c', String(this.config.concurrency || 10),
      '-rl', String(this.config.rateLimit || 150),
      '-o', outFile,
      '-silent',
      '-jc' // include js-crawled endpoints
    ];

    if (this.config.formExtraction) {
      args.push('-fx');
    }
    if (this.config.headless) {
      args.push('-hl');
    }

    for (const header of this.authManager.getHttpHeaders()) {
      args.push('-H', header);
    }

    return { args, outFile };
  }

  async run(target) {
    const available = await this.isAvailable();
    if (!available) {
      log.warn('Katana binary not found on PATH. Skipping crawl step (results will be incomplete).');
      log.warn('Install with: go install github.com/projectdiscovery/katana/cmd/katana@latest');
      return { urls: [], outFile: null, skipped: true };
    }

    const { args, outFile } = this.buildArgs(target);
    log.info(`Crawling ${target} with Katana (depth=${this.config.depth}, jsCrawl=${this.config.jsCrawl})`);

    await withRetry(
      () => run('katana', args, { timeoutMs: (this.config.timeoutSeconds || 600) * 1000 }),
      { retries: 2, label: 'katana crawl' }
    );

    const urls = readLines(outFile).filter(Boolean);
    log.success(`Katana discovered ${urls.length} URLs`);

    const structured = urls.map((url) => ({ url, source: 'katana' }));
    writeJson(path.join(this.runOutputDir, 'urls.json'), structured);

    return { urls: structured, outFile, skipped: false };
  }
}

module.exports = { KatanaRunner };
