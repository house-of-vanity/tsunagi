import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';

const marker = "import * as external from '../controllers/sources.mjs';";
const intro = marker + "\nimport { dirname as renshiParent } from 'node:path';\nconst renshiData = process.env.IMMICH_MEDIA_LOCATION && process.env.RENSHI_PROFILE ? renshiParent(process.env.IMMICH_MEDIA_LOCATION) : undefined;\n";

const patches = {
  library: [
    ['this.lock = await this.databaseRepository.tryLock(DatabaseLock.Library);',
      'if (this.lock && renshiData) this.stopRenshi = external.monitor(this, renshiData);'],
    ['async onShutdown() {','this.stopRenshi?.();'],
    ['async watch(id) {','if (renshiData && external.uuid.test(id) && (await external.listSources(renshiData)).some(s => s.id === id)) return false;'],
    ['async handleAssetRemoval(job) {','if (job.paths.some(path => external.managed(renshiData, path))) return JobStatus.Skipped;'],
    ['const assetPath = path.normalize(filePath);',
      'if (!await external.onlineFile(renshiData, assetPath)) throw Error("Source disconnected");'],
    ['async handleQueueSyncFiles(job) {\n        const library = await this.libraryRepository.get(job.id);',
      `if (library && library.importPaths.some(path => external.managed(renshiData, path))) {
            this.renshiScans ??= new Set();
            if (this.renshiScans.has(job.id)) return JobStatus.Skipped;
            this.renshiScans.add(job.id);
            try {
                await external.scanLibrary(this, renshiData, library, name => mimeTypes.isAsset(name));
                return JobStatus.Success;
            } finally { this.renshiScans.delete(job.id); }
        }`],
  ],
  metadata: [
    ['const asset = await this.assetJobRepository.getForSidecarWriteJob(id);',
      'if (external.managed(renshiData, asset?.originalPath)) return JobStatus.Skipped;'],
    ['this.assetJobRepository.getForMetadataExtraction(data.id),\n        ]);',
      'if (asset && !await external.onlineFile(renshiData, asset.originalPath)) return JobStatus.Skipped;'],
  ],
  asset: [
    ['const asset = await this.assetJobRepository.getForAssetDeletion(id);',
      'if (external.managed(renshiData, asset?.originalPath)) return JobStatus.Skipped;'],
  ],
  media: [
    ['async handleGenerateThumbnails({ id }) {\n        const asset = await this.assetJobRepository.getForGenerateThumbnailJob(id);',
      'if (asset && !await external.onlineFile(renshiData, asset.originalPath)) return JobStatus.Skipped;'],
    ['await this.syncFiles(asset.files, generated.files);\n        const thumbhash = editedGenerated?.thumbhash || generated.thumbhash;',
      'await external.registerPreview(renshiData, asset, generated.files);'],
  ],
  'asset-media': [
    ['const asset = await this.assetRepository.getForOriginal(id, isEditedOnly(auth, dto.edited));',
      'if (!await external.onlineFile(renshiData, asset.originalPath)) throw new NotFoundException("External folder offline");'],
    ['const asset = await this.assetRepository.getForVideo(id);',
      'if (asset && !await external.onlineFile(renshiData, asset.originalPath)) throw new NotFoundException("External folder offline");'],
    ['const { originalPath, originalFileName, path } = await this.assetRepository.getForThumbnail(id, size, edited);',
      `const fallback = await external.previewFallback(this, renshiData, id, originalPath, path, size, edited, JobName.AssetGenerateThumbnails);
        if (fallback) return new ImmichFileResponse({fileName:id+'.webp',path:fallback,contentType:mimeTypes.lookup(fallback),cacheControl:CacheControl.PrivateWithoutCache});`],
  ],
};

export function overlay(name,source) {
  source=source.replaceAll('\r\n','\n');
  if (source.startsWith(marker)) return source;
  const replace=(anchor,updated)=>{
    if (source.split(anchor).length!==2) throw Error('Renshi needs review of '+name+' at '+anchor);
    source=source.replace(anchor,()=>updated);
  };
  for (const [anchor,extra] of patches[name]) replace(anchor,anchor+'\n        '+extra);
  if (name==='media') {
    const base='async handleGenerateThumbnails({ id }) {';
    const start=source.indexOf(base);
    const end=source.indexOf('async extractImage(',start);
    const section=source.slice(start,end);
    const config='const config = await this.getConfig({ withCache: true });';
    if (!section.includes(config)) throw Error('Renshi needs review of thumbnail settings');
    replace(section,section.replace(config,
      'const sharedConfig = await this.getConfig({ withCache: true });\n        const config = external.managed(renshiData, asset?.originalPath) ? external.microConfig(sharedConfig) : sharedConfig;'));
  }
  return intro+source;
}

export function applyLibraries(dist) {
  const changes = Object.keys(patches).map(name=>{
    const file=join(dist,'services',name+'.service.js');
    const before=readFileSync(file,'utf8');
    return {file,before,after:overlay(name,before)};
  });
  for (const {file,before,after} of changes) {
    if (before===after) continue;
    // The staging tree can share hardlinks with the upstream build.
    writeFileSync(file+'.renshi',after);
    renameSync(file+'.renshi',file);
  }
}
