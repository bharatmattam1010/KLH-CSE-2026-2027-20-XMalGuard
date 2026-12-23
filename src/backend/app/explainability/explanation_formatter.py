import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ExplanationFormatter:
    """
    Formatter to convert raw SHAP values and model outputs into human-readable explanations.
    """
    
    # Mapping of feature names to human-readable descriptions (covers all 35 model features)
    FEATURE_DESCRIPTIONS = {
        'machine_type': 'Target CPU architecture code (e.g., 332 = x86 32-bit, 34404 = x64 64-bit)',
        'number_of_sections': 'Total number of PE sections declared in the COFF file header',
        'timestamp': 'Compile-time Unix timestamp in the PE header (often spoofed or zeroed in malware)',
        'characteristics': 'COFF header bit flags describing executable type, relocations, and attributes',
        'entry_point': 'Relative virtual address where program execution begins',
        'image_base': 'Preferred virtual memory load address of the executable',
        'subsystem': 'Target Windows execution subsystem (e.g., GUI = 2, Console = 3)',
        'dll_characteristics': 'Security/loading flags such as ASLR, DEP/NX, and Control Flow Guard',
        'size_of_image': 'Total size of the executable image when loaded into virtual memory',
        'size_of_headers': 'Combined size of DOS stub, PE headers, and section table',
        'section_mean_entropy': 'Average Shannon entropy across PE sections (higher values suggest packing/encryption)',
        'section_max_entropy': 'Maximum Shannon entropy among PE sections (>7.0 often indicates packed/encrypted payloads)',
        'section_min_entropy': 'Minimum Shannon entropy among PE sections (very low values may indicate padding)',
        'section_mean_virtual_size': 'Average virtual memory footprint across all PE sections',
        'section_mean_raw_size': 'Average on-disk raw data size across all PE sections',
        'executable_sections': 'Number of sections marked as executable in memory',
        'writable_sections': 'Number of sections marked as writable (high counts can indicate self-modifying code)',
        'high_entropy_sections': 'Count of PE sections exceeding high entropy threshold (possible packing/obfuscation)',
        'virtual_raw_size_ratio': 'Ratio of virtual size to raw on-disk size (high ratio suggests runtime unpacking)',
        'num_imported_dlls': 'Number of unique DLL libraries imported by the executable',
        'num_imported_functions': 'Total number of imported API functions across all DLLs',
        'suspicious_import_count': 'Number of Windows API imports commonly associated with potentially malicious behavior',
        'has_debug_imports': 'Indicates presence of debugging/anti-analysis APIs (e.g., IsDebuggerPresent)',
        'has_network_imports': 'Indicates presence of networking APIs (e.g., socket, connect, InternetOpen)',
        'has_crypto_imports': 'Indicates presence of cryptographic APIs (e.g., CryptEncrypt, CryptDecrypt)',
        'has_process_imports': 'Indicates presence of process manipulation APIs (e.g., CreateRemoteThread, WriteProcessMemory)',
        'has_registry_imports': 'Indicates presence of Windows Registry modification APIs (e.g., RegSetValueEx)',
        'num_exports': 'Number of exported functions declared in the PE export directory',
        'file_size': 'Total size of the analyzed PE file in bytes',
        'file_entropy': 'Overall Shannon entropy of the raw binary (0.0 = uniform, 8.0 = random/encrypted)',
        'printable_string_count': 'Count of printable ASCII strings extracted from the binary',
        'avg_string_length': 'Average length of extracted printable ASCII strings',
        'suspicious_string_count': 'Number of strings matching suspicious security-related keywords',
        'url_count': 'Count of embedded HTTP/HTTPS URL strings found in the binary',
        'has_upx_signature': 'Presence of UPX packer signatures in PE section names',
    }

    def __init__(self):
        """Initialize the formatter."""
        pass

    def format_explanation(self, shap_result: Dict[str, Any], prediction: str, confidence: float) -> Dict[str, Any]:
        """
        Format SHAP result into a human-readable explanation structure.

        Args:
            shap_result: The raw output from ShapExplainer.explain().
            prediction: The string prediction label (e.g., 'MALICIOUS', 'BENIGN').
            confidence: Float confidence score between 0.0 and 1.0 (or 0-100).

        Returns:
            Dictionary with formatted explanation fields.
        """
        # Normalize confidence to percentage
        if confidence <= 1.0:
            conf_percent = confidence * 100
        else:
            conf_percent = confidence
            
        try:
            # 1. Summary
            summary = (f"The model classified this file as {prediction.upper()} "
                       f"with {conf_percent:.1f}% confidence. "
                       f"The following features contributed most to this prediction:")
            
            # 2. Confidence Interpretation
            if conf_percent >= 90:
                confidence_interpretation = "Very high confidence"
            elif conf_percent >= 75:
                confidence_interpretation = "High confidence"
            elif conf_percent >= 60:
                confidence_interpretation = "Moderate confidence"
            else:
                confidence_interpretation = "Low confidence — consider additional analysis"

            # 3. Top Features Table
            top_features_table = []
            
            # Extract top 10 features from shap_result
            if 'shap_values' in shap_result:
                # Top 5 positive and Top 5 negative or just top 10 absolute
                # We'll use the pre-sorted top 10 absolute from shap_values
                sorted_vals = sorted(shap_result['shap_values'], key=lambda x: abs(x['value']), reverse=True)[:10]
                
                for item in sorted_vals:
                    feature = item['feature']
                    val = item['value']
                    
                    if val > 0:
                        direction = "toward malicious"
                    elif val < 0:
                        direction = "toward benign"
                    else:
                        direction = "neutral"
                        
                    desc = self.FEATURE_DESCRIPTIONS.get(feature, "Feature description not available.")
                    
                    top_features_table.append({
                        "feature": feature,
                        "contribution": float(val),
                        "direction": direction,
                        "description": desc
                    })

            # 4. Disclaimer
            disclaimer = (
                "Note: These features contributed to the model's statistical prediction. "
                "A high contribution does not prove malicious intent — it indicates the feature "
                "influenced the model's decision. Manual analysis is recommended for confirmation."
            )

            return {
                "summary": summary,
                "top_features_table": top_features_table,
                "feature_descriptions": self.FEATURE_DESCRIPTIONS,
                "disclaimer": disclaimer,
                "confidence_interpretation": confidence_interpretation
            }
            
        except Exception as e:
            logger.error(f"Error formatting explanation: {e}")
            return {
                "summary": f"Failed to format explanation: {str(e)}",
                "top_features_table": [],
                "feature_descriptions": self.FEATURE_DESCRIPTIONS,
                "disclaimer": "Explanation formatting failed.",
                "confidence_interpretation": "Unknown confidence"
            }
