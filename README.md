# Verixa-Identix

## SSP acknowledgement checks

Scholarship submissions compare the acknowledgement's Student ID, student name,
and father name with the entered SSP ID and trusted student record. Databases
gain a `father_name` column automatically, but records without a father name
cannot pass scholarship checks. Run `python AddStudent.py` and enter the
student's USN and father name; for an existing USN, the script updates only that
trusted father-name value.