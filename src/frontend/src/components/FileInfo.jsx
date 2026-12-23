import React from 'react';

function FileInfo({ info }) {
  if (!info) return null;

  const getArchName = (machine) => {
    if (machine === 332) return 'x86 (32-bit)';
    if (machine === 34404) return 'x64 (64-bit)';
    if (machine === undefined || machine === null || machine === '') return 'Unknown';
    return `Unknown (${machine})`;
  };

  const sizeBytes = info.size ?? info.file_size;
  const sizeKb = sizeBytes !== undefined && sizeBytes !== null && !Number.isNaN(Number(sizeBytes))
    ? `${(Number(sizeBytes) / 1024).toFixed(2)} KB`
    : 'N/A';

  const machine = info.pe_info?.machine ?? info.machine_type;
  const subsystem = info.pe_info?.subsystem ?? info.subsystem ?? 'N/A';
  const numSections = info.pe_info?.number_of_sections ?? info.number_of_sections ?? 'N/A';

  const md5 = info.hashes?.md5 || info.md5 || 'N/A';
  const sha1 = info.hashes?.sha1 || info.sha1 || 'N/A';
  const sha256 = info.hashes?.sha256 || info.sha256 || 'N/A';

  return (
    <div className="card">
      <h3 className="mb-4">File Information</h3>
      <div className="grid grid-cols-2">
        <div>
          <p><strong>Filename:</strong> {info.filename || 'N/A'}</p>
          <p><strong>Size:</strong> {sizeKb}</p>
          <p><strong>Architecture:</strong> {getArchName(machine)}</p>
          <p><strong>Subsystem:</strong> {subsystem}</p>
          <p><strong>Sections:</strong> {numSections}</p>
        </div>
        <div>
          <p><strong>MD5:</strong> <br/><span style={{fontFamily: 'monospace', fontSize: '0.9em', wordBreak: 'break-all'}}>{md5}</span></p>
          <p><strong>SHA-1:</strong> <br/><span style={{fontFamily: 'monospace', fontSize: '0.9em', wordBreak: 'break-all'}}>{sha1}</span></p>
          <p><strong>SHA-256:</strong> <br/><span style={{fontFamily: 'monospace', fontSize: '0.9em', wordBreak: 'break-all'}}>{sha256}</span></p>
        </div>
      </div>
    </div>
  );
}

export default FileInfo;
